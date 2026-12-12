package stream

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/inkdust2021/vibeguard/internal/redact"
	"github.com/inkdust2021/vibeguard/internal/restore"
	"github.com/inkdust2021/vibeguard/internal/session"
)

const testPlaceholder = "__VG_SECRET_010d9221706c__"
const testOriginal = "hunter2-FAKE-canary-7Q9xZ"

func chatEngine(t *testing.T) *restore.Engine {
	return chatEngineWithOriginal(t, testOriginal)
}

func chatEngineWithOriginal(t *testing.T, original string) *restore.Engine {
	t.Helper()
	s := session.NewManager(time.Hour, 100)
	t.Cleanup(s.Close)
	s.Register(testPlaceholder, original)
	return restore.NewEngine(s, "__VG_")
}

func chunk(t *testing.T, delta map[string]any, finish any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1792335158, "model": "m",
		"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return "data: " + string(b) + "\n\n"
}

// collect re-assembles content and tool-call arguments from a restored Chat Completions stream.
func collect(t *testing.T, out string) (content, args string) {
	t.Helper()
	for _, ev := range strings.Split(out, "\n\n") {
		ev = strings.TrimSpace(ev)
		if !strings.HasPrefix(ev, "data: {") {
			continue
		}
		var obj struct {
			Created json.Number `json:"created"`
			Choices []struct {
				Delta struct {
					Content      string `json:"content"`
					FunctionCall struct {
						Arguments string `json:"arguments"`
					} `json:"function_call"`
					ToolCalls []struct {
						Function struct {
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(ev, "data: ")), &obj); err != nil {
			t.Fatalf("invalid JSON event %q: %v", ev, err)
		}
		if obj.Created.String() != "1792335158" {
			t.Fatalf("created mangled: %q", obj.Created)
		}
		for _, c := range obj.Choices {
			content += c.Delta.Content
			args += c.Delta.FunctionCall.Arguments
			for _, tc := range c.Delta.ToolCalls {
				args += tc.Function.Arguments
			}
		}
	}
	return content, args
}

func runStream(t *testing.T, events []string) string {
	t.Helper()
	return readChatStream(t, strings.NewReader(strings.Join(events, "")), chatEngine(t))
}

func readChatStream(t *testing.T, input io.Reader, eng *restore.Engine) string {
	t.Helper()
	r := NewSSERestoringReader(io.NopCloser(input), eng)
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestChatCompletionsSplitContent(t *testing.T) {
	out := runStream(t, []string{
		chunk(t, map[string]any{"role": "assistant", "content": "pw: __V"}, nil),
		chunk(t, map[string]any{"content": "G_SECRET_010d92"}, nil),
		chunk(t, map[string]any{"content": "21706c_"}, nil),
		chunk(t, map[string]any{"content": "_ done"}, nil),
		chunk(t, map[string]any{}, "stop"),
		"data: [DONE]\n\n",
	})
	content, _ := collect(t, out)
	if content != "pw: "+testOriginal+" done" {
		t.Fatalf("content = %q", content)
	}
	if strings.Contains(out, "__VG_") {
		t.Fatalf("placeholder leaked downstream: %s", out)
	}
}

func TestChatCompletionsSplitToolArguments(t *testing.T) {
	out := runStream(t, []string{
		chunk(t, map[string]any{"tool_calls": []any{map[string]any{"index": 0, "id": "call_1", "type": "function",
			"function": map[string]any{"name": "bash", "arguments": ""}}}}, nil),
		chunk(t, map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": `{"command":"login --pw __VG_SEC`}}}}, nil),
		chunk(t, map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": `RET_010d9221706c__"}`}}}}, nil),
		chunk(t, map[string]any{}, "tool_calls"),
		"data: [DONE]\n\n",
	})
	_, args := collect(t, out)
	if args != `{"command":"login --pw `+testOriginal+`"}` {
		t.Fatalf("args = %q", args)
	}
}

func TestChatCompletionsTailFlushedBeforeFinish(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delta map[string]any
	}{
		{"empty delta", map[string]any{}},
		{"null delta", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := runStream(t, []string{
				chunk(t, map[string]any{"content": "snake_"}, nil),
				chunk(t, tc.delta, "stop"),
				"data: [DONE]\n\n",
			})
			content, _ := collect(t, out)
			if content != "snake_" {
				t.Fatalf("content = %q", content)
			}
			tail := strings.Index(out, `"content":"_"`)
			if tail == -1 || tail > strings.Index(out, `"stop"`) {
				t.Fatalf("tail must precede the finish chunk: %s", out)
			}
		})
	}
}

func TestChatCompletionsTailInFinishChunk(t *testing.T) {
	out := runStream(t, []string{
		chunk(t, map[string]any{"content": "snake_"}, "stop"),
		"data: [DONE]\n\n",
	})
	content, _ := collect(t, out)
	if content != "snake_" {
		t.Fatalf("content = %q, want snake_", content)
	}
}

func TestChatCompletionsTailAtEOF(t *testing.T) {
	input := chunk(t, map[string]any{"content": "snake_"}, nil)
	for _, tc := range []struct {
		name   string
		reader io.Reader
	}{
		{"EOF on its own", strings.NewReader(input)},
		{"data and EOF together", iotest.DataErrReader(strings.NewReader(input))},
		{"DONE sentinel", strings.NewReader(input + "data: [DONE]\n\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := readChatStream(t, tc.reader, chatEngine(t))
			content, _ := collect(t, out)
			if content != "snake_" {
				t.Fatalf("content = %q, want snake_", content)
			}
		})
	}
}

func TestChatCompletionsLegacyArguments(t *testing.T) {
	out := runStream(t, []string{
		chunk(t, map[string]any{"function_call": map[string]any{"name": "lookup", "arguments": `{"value":"` + testPlaceholder[:7]}}, nil),
		chunk(t, map[string]any{"function_call": map[string]any{"arguments": testPlaceholder[7:] + `","label":"snake_`}}, nil),
		chunk(t, map[string]any{"function_call": map[string]any{"arguments": `"}`}}, "function_call"),
		"data: [DONE]\n\n",
	})
	_, args := collect(t, out)
	if args != `{"value":"`+testOriginal+`","label":"snake_"}` || !strings.Contains(out, `"name":"lookup"`) {
		t.Fatalf("legacy function call = %s", out)
	}
}

func TestChatCompletionsAdjacentPlaceholders(t *testing.T) {
	for split := 1; split <= len(testPlaceholder); split++ {
		t.Run(testPlaceholder[:split], func(t *testing.T) {
			out := runStream(t, []string{
				chunk(t, map[string]any{"content": testPlaceholder + testPlaceholder[:split]}, nil),
				chunk(t, map[string]any{"content": testPlaceholder[split:]}, "stop"),
				"data: [DONE]\n\n",
			})
			content, _ := collect(t, out)
			if content != testOriginal+testOriginal {
				t.Fatalf("content = %q", content)
			}
		})
	}
}

func TestChatCompletionsEscapesRestoredArguments(t *testing.T) {
	const original = "a\"b\\c\n"
	out := readChatStream(t, strings.NewReader(strings.Join([]string{
		chunk(t, map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": `{"value":"` + testPlaceholder[:7]}}}}, nil),
		chunk(t, map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": testPlaceholder[7:] + `"}`}}}}, "tool_calls"),
		"data: [DONE]\n\n",
	}, "")), chatEngineWithOriginal(t, original))
	_, args := collect(t, out)
	var decoded map[string]string
	if err := json.Unmarshal([]byte(args), &decoded); err != nil || decoded["value"] != original {
		t.Fatalf("restored arguments = %q, decode error = %v", args, err)
	}
}

func TestChatCompletionsRestoresRefusal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fragments []string
	}{
		{"full placeholder", []string{"Notice " + testPlaceholder}},
		{"split placeholder", []string{"Notice " + testPlaceholder[:7], testPlaceholder[7:]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			for i, fragment := range tc.fragments {
				var finish any
				if i == len(tc.fragments)-1 {
					finish = "stop"
				}
				events = append(events, chunk(t, map[string]any{"refusal": fragment}, finish))
			}
			out := runStream(t, append(events, "data: [DONE]\n\n"))
			if !strings.Contains(out, testOriginal) || strings.Contains(out, "__VG_") {
				t.Fatalf("refusal was not restored: %q", out)
			}
		})
	}
}

func TestChatCompletionsRestoresLongPlaceholders(t *testing.T) {
	s := session.NewManager(time.Hour, 100)
	t.Cleanup(s.Close)
	e := redact.NewEngine(s, "__VG_")
	e.AddKeyword(testOriginal, strings.Repeat("X", 520))
	token, matches := e.RedactWithMatches([]byte(testOriginal))
	if len(matches) != 1 || len(token) <= 513 {
		t.Fatalf("expected a long placeholder, got %d matches and %d bytes", len(matches), len(token))
	}

	for _, cut := range []int{513, len(token) - 1} {
		input := chunk(t, map[string]any{"content": string(token[:cut])}, nil) +
			chunk(t, map[string]any{"content": string(token[cut:])}, "stop") + "data: [DONE]\n\n"
		out := readChatStream(t, strings.NewReader(input), restore.NewEngine(s, "__VG_"))
		got, _ := collect(t, out)
		if got != testOriginal {
			t.Fatalf("placeholder split at %d was not restored", cut)
		}
	}
}
