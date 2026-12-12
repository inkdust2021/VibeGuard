package stream

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/inkdust2021/vibeguard/internal/restore"
	"github.com/inkdust2021/vibeguard/internal/session"
)

func responsesDelta(t *testing.T, text string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"type": "response.output_text.delta", "delta": text})
	if err != nil {
		t.Fatal(err)
	}
	return "event: response.output_text.delta\ndata: " + string(b) + "\n\n"
}

// A delta ending in "_" is held back (it may start a placeholder). The emitted part must not be
// overwritten when the held-back tail is compacted to the front of the buffer.
func TestTextStreamRestorerDoesNotAliasBuffer(t *testing.T) {
	eng := restore.NewEngine(session.NewManager(time.Hour, 100), "__VG_")
	stream := responsesDelta(t, "snake_") + responsesDelta(t, "case done") + "event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n"
	out, err := io.ReadAll(NewSSERestoringReader(io.NopCloser(strings.NewReader(stream)), eng))
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for _, ev := range strings.Split(string(out), "\n\n") {
		for _, ln := range strings.Split(ev, "\n") {
			if !strings.HasPrefix(ln, "data: {") {
				continue
			}
			var obj struct {
				Delta string `json:"delta"`
			}
			_ = json.Unmarshal([]byte(strings.TrimPrefix(ln, "data: ")), &obj)
			text.WriteString(obj.Delta)
		}
	}
	if text.String() != "snake_case done" {
		t.Fatalf("got %q, want %q", text.String(), "snake_case done")
	}
}

func TestTextStreamRestorerHandlesPrefixInCategory(t *testing.T) {
	s := session.NewManager(time.Hour, 100)
	defer s.Close()
	const token = "__VG_CUSTOM_VG_GROUP_0123456789ab__"
	s.Register(token, "value")
	r := newTextStreamRestorer(restore.NewEngine(s, "__VG_"))
	got := r.Feed("__VG_CUSTOM_VG_GROUP_") + r.Feed("0123456789ab__") + r.Flush()
	if got != "value" {
		t.Fatalf("restored text = %q", got)
	}
}

func BenchmarkSSEEventFragmentation(b *testing.B) {
	for _, size := range []int{32 << 10, 128 << 10, 512 << 10} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			const prefix = "data: "
			input := prefix + strings.Repeat("x", size) + "\r\n\r\n"
			s := session.NewManager(time.Hour, 100)
			b.Cleanup(s.Close)
			eng := restore.NewEngine(s, "__VG_")
			b.SetBytes(int64(len(input)))
			for i := 0; i < b.N; i++ {
				upstream := io.NopCloser(iotest.OneByteReader(strings.NewReader(input)))
				if _, err := io.Copy(io.Discard, NewSSERestoringReader(upstream, eng)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSSEWithInitialUTF8BOM(t *testing.T) {
	const original = `path "quoted" \ value`
	event := chunk(t, map[string]any{"content": testPlaceholder}, nil)
	for _, lineEnding := range []string{"\n", "\r\n", "\r"} {
		t.Run(fmt.Sprintf("%q", lineEnding), func(t *testing.T) {
			wire := "\ufeff" + strings.ReplaceAll(event+"data: [DONE]\n\n", "\n", lineEnding)
			out := readChatStream(t, iotest.OneByteReader(strings.NewReader(wire)), chatEngineWithOriginal(t, original))
			normalized := strings.ReplaceAll(strings.ReplaceAll(out, "\r\n", "\n"), "\r", "\n")
			content, _ := collect(t, strings.TrimPrefix(normalized, "\ufeff"))
			if content != original {
				t.Fatalf("content = %q, want %q", content, original)
			}
		})
	}
}
