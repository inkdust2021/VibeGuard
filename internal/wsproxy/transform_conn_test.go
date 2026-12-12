package wsproxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/inkdust2021/vibeguard/internal/redact"
	"github.com/inkdust2021/vibeguard/internal/restore"
	"github.com/inkdust2021/vibeguard/internal/session"
)

func TestTransformConnWrite_RedactsMaskedTextFrame(t *testing.T) {
	sess := session.NewManager(time.Minute, 16)
	t.Cleanup(sess.Close)

	eng := redact.NewEngine(sess, "__VG_")
	eng.AddKeyword("Alice", "NAME")

	clientSide, upstreamSide := io.Pipe()
	defer upstreamSide.Close()

	conn := NewTransformConn(pipeReadWriteCloser{Reader: bytes.NewReader(nil), Writer: upstreamSide, closer: io.NopCloser(bytes.NewReader(nil))}, eng, restore.NewEngine(sess, "__VG_"))

	raw, err := buildFrame(true, wsOpcodeText, true, []byte("hello Alice"))
	if err != nil {
		t.Fatalf("build frame: %v", err)
	}

	done := make(chan []byte, 1)
	go func() {
		buf, _ := io.ReadAll(clientSide)
		done <- buf
	}()

	if n, err := conn.Write(raw); err != nil || n != len(raw) {
		t.Fatalf("write failed: n=%d err=%v", n, err)
	}
	_ = upstreamSide.Close()

	out := <-done
	frame, ok, err := parseFrame(out)
	if err != nil || !ok {
		t.Fatalf("parse output frame failed: ok=%v err=%v", ok, err)
	}
	if bytes.Contains(frame.payload, []byte("Alice")) {
		t.Fatalf("expected Alice to be redacted, got %q", frame.payload)
	}
	if !strings.Contains(string(frame.payload), "__VG_NAME_") {
		t.Fatalf("expected placeholder in payload, got %q", frame.payload)
	}
}

func TestTransformConnRead_RestoresTextFrame(t *testing.T) {
	sess := session.NewManager(time.Minute, 16)
	t.Cleanup(sess.Close)

	eng := redact.NewEngine(sess, "__VG_")
	eng.AddKeyword("Alice", "NAME")
	redacted, _ := eng.RedactWithMatches([]byte("hello Alice"))

	serverFrame, err := buildFrame(true, wsOpcodeText, false, redacted)
	if err != nil {
		t.Fatalf("build frame: %v", err)
	}

	conn := NewTransformConn(pipeReadWriteCloser{
		Reader: bytes.NewReader(serverFrame),
		Writer: io.Discard,
		closer: io.NopCloser(bytes.NewReader(nil)),
	}, eng, restore.NewEngine(sess, "__VG_"))

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("read failed: %v", err)
	}

	frame, ok, err := parseFrame(buf[:n])
	if err != nil || !ok {
		t.Fatalf("parse restored frame failed: ok=%v err=%v", ok, err)
	}
	if string(frame.payload) != "hello Alice" {
		t.Fatalf("expected restored payload, got %q", frame.payload)
	}
}

func TestTransformConnWrite_RedactsJSONPromptOnly(t *testing.T) {
	sess := session.NewManager(time.Minute, 16)
	t.Cleanup(sess.Close)

	eng := redact.NewEngine(sess, "__VG_")
	eng.AddKeyword("Alice", "NAME")

	clientSide, upstreamSide := io.Pipe()
	defer upstreamSide.Close()

	conn := NewTransformConn(pipeReadWriteCloser{
		Reader: bytes.NewReader(nil),
		Writer: upstreamSide,
		closer: io.NopCloser(bytes.NewReader(nil)),
	}, eng, restore.NewEngine(sess, "__VG_"))

	payload := []byte(`{"type":"response.create","metadata":{"note":"Alice"},"input":[{"role":"user","content":[{"type":"input_text","text":"hello Alice"}]}]}`)
	raw, err := buildFrame(true, wsOpcodeText, true, payload)
	if err != nil {
		t.Fatalf("build frame: %v", err)
	}

	done := make(chan []byte, 1)
	go func() {
		buf, _ := io.ReadAll(clientSide)
		done <- buf
	}()

	if n, err := conn.Write(raw); err != nil || n != len(raw) {
		t.Fatalf("write failed: n=%d err=%v", n, err)
	}
	_ = upstreamSide.Close()

	out := <-done
	frame, ok, err := parseFrame(out)
	if err != nil || !ok {
		t.Fatalf("parse output frame failed: ok=%v err=%v", ok, err)
	}

	var body map[string]any
	if err := json.Unmarshal(frame.payload, &body); err != nil {
		t.Fatalf("unmarshal output payload: %v", err)
	}

	if got := body["type"]; got != "response.create" {
		t.Fatalf("expected type to stay unchanged, got %#v", got)
	}

	metadata, _ := body["metadata"].(map[string]any)
	if got := metadata["note"]; got != "Alice" {
		t.Fatalf("expected metadata.note to remain unchanged, got %#v", got)
	}

	input, _ := body["input"].([]any)
	msg, _ := input[0].(map[string]any)
	content, _ := msg["content"].([]any)
	part, _ := content[0].(map[string]any)
	text, _ := part["text"].(string)
	if !strings.Contains(text, "__VG_NAME_") {
		t.Fatalf("expected prompt text to contain placeholder, got %q", text)
	}
}

type pipeReadWriteCloser struct {
	io.Reader
	io.Writer
	closer io.Closer
}

func (p pipeReadWriteCloser) Close() error {
	if p.closer == nil {
		return nil
	}
	return p.closer.Close()
}

func TestTransformConnRestoresFragmentedJSONWithoutChangingControlOrBinary(t *testing.T) {
	const placeholder = "__VG_PATH_02468ace1234__"
	const original = `path "quoted" \ value`
	sess := session.NewManager(time.Minute, 16)
	t.Cleanup(sess.Close)
	sess.Register(placeholder, original)

	payload := `{"type":"response.output_text.delta","delta":"` + placeholder + `"}`
	index := strings.Index(payload, placeholder) + 7
	var wire []byte
	for _, part := range []struct {
		fin     bool
		opcode  byte
		payload string
	}{
		{false, wsOpcodeText, payload[:index]},
		{true, wsOpcodePing, "keepalive"},
		{true, wsOpcodeContinuation, payload[index:]},
		{true, wsOpcodeBinary, placeholder},
	} {
		frame, err := buildFrame(part.fin, part.opcode, false, []byte(part.payload))
		if err != nil {
			t.Fatal(err)
		}
		wire = append(wire, frame...)
	}
	conn := NewTransformConn(pipeReadWriteCloser{
		Reader: iotest.OneByteReader(bytes.NewReader(wire)), Writer: io.Discard,
	}, nil, restore.NewEngine(sess, "__VG_"))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []byte{wsOpcodePing, wsOpcodeText, wsOpcodeBinary} {
		frame, ok, err := parseFrame(got)
		if err != nil || !ok || frame.opcode != want {
			t.Fatalf("frame opcode = %d, want %d, complete = %t, error = %v", frame.opcode, want, ok, err)
		}
		got = got[frame.totalLen:]
		switch want {
		case wsOpcodePing:
			if string(frame.payload) != "keepalive" {
				t.Fatal("ping payload changed")
			}
		case wsOpcodeText:
			var event struct{ Delta string }
			if err := json.Unmarshal(frame.payload, &event); err != nil || event.Delta != original {
				t.Fatalf("invalid restored JSON: %q, error = %v", frame.payload, err)
			}
		case wsOpcodeBinary:
			if string(frame.payload) != placeholder {
				t.Fatal("binary payload changed")
			}
		}
	}
	if len(got) != 0 {
		t.Fatalf("%d unexpected trailing bytes", len(got))
	}
}

func TestResponsesToolArgumentsSpanWebSocketMessages(t *testing.T) {
	const placeholder = "__VG_PATH_02468ace1234__"
	const original = `O'Brien "fixture" \ 文件.txt`
	sess := session.NewManager(time.Minute, 16)
	t.Cleanup(sess.Close)
	sess.Register(placeholder, original)

	var wire []byte
	add := func(kind string, idx int, payload map[string]any) {
		t.Helper()
		payload["type"], payload["output_index"], payload["item_id"] = kind, idx, fmt.Sprintf("fc_%d", idx)
		payload["sequence_number"] = json.Number("9007199254740993")
		data, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := buildFrame(true, wsOpcodeText, false, data)
		if err != nil {
			t.Fatal(err)
		}
		wire = append(wire, frame...)
	}
	for i, name := range []string{"Read", "Bash"} {
		add("response.output_item.added", i, map[string]any{
			"item": map[string]any{"type": "function_call", "name": name, "id": fmt.Sprintf("fc_%d", i)},
		})
	}
	command := "printf '%s' './" + placeholder + "'"
	readArgs, _ := json.Marshal(map[string]string{"value": placeholder})
	bashArgs, _ := json.Marshal(map[string]string{"command": command})
	for i, args := range [][]byte{readArgs, bashArgs} {
		cut := bytes.Index(args, []byte(placeholder)) + 7
		add("response.function_call_arguments.delta", i, map[string]any{"delta": string(args[:cut])})
	}
	ping, err := buildFrame(true, wsOpcodePing, false, []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	wire = append(wire, ping...)
	for i, args := range [][]byte{readArgs, bashArgs} {
		cut := bytes.Index(args, []byte(placeholder)) + 7
		add("response.function_call_arguments.delta", i, map[string]any{"delta": string(args[cut:])})
		add("response.function_call_arguments.done", i, map[string]any{"arguments": string(args)})
	}

	conn := NewTransformConn(pipeReadWriteCloser{
		Reader: iotest.OneByteReader(bytes.NewReader(wire)), Writer: io.Discard,
	}, nil, restore.NewEngine(sess, "__VG_"))
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	var merged [2]string
	var final [2]string
	var pingSeen bool
	for len(got) > 0 {
		frame, ok, err := parseFrame(got)
		if err != nil || !ok {
			t.Fatalf("frame lost: complete = %t, error = %v", ok, err)
		}
		got = got[frame.totalLen:]
		if frame.opcode == wsOpcodePing {
			pingSeen = string(frame.payload) == "fixture"
			continue
		}
		var event struct {
			Type, Delta, Arguments string
			OutputIndex            int         `json:"output_index"`
			Sequence               json.Number `json:"sequence_number"`
		}
		if err := json.Unmarshal(frame.payload, &event); err != nil || event.Sequence != "9007199254740993" {
			t.Fatalf("event metadata corrupted: %s (%v)", frame.payload, err)
		}
		switch event.Type {
		case "response.function_call_arguments.delta":
			merged[event.OutputIndex] += event.Delta
		case "response.function_call_arguments.done":
			final[event.OutputIndex] = event.Arguments
		}
	}
	for i, want := range []string{original, "printf '%s' './" + strings.ReplaceAll(original, "'", "'\\''") + "'"} {
		for _, arguments := range []string{merged[i], final[i]} {
			var value map[string]string
			key := []string{"value", "command"}[i]
			if err := json.Unmarshal([]byte(arguments), &value); err != nil || value[key] != want {
				t.Fatalf("tool %d value = %q, want %q, error = %v", i, value[key], want, err)
			}
		}
	}
	if !pingSeen {
		t.Fatal("ping frame did not survive interleaved tool messages")
	}
}
