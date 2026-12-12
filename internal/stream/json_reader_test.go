package stream

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func TestJSONRestoringReaderRestoresToolResponses(t *testing.T) {
	const original = `path "quoted" \ value`
	args := `{"path":"` + testPlaceholder + `","number":9007199254740993}`
	cases := []struct {
		name, body string
	}{
		{"Chat Completions", `{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"read","arguments":` + quoteTestJSON(t, args) + `}}]}}]}`},
		{"legacy Chat Completions", `{"choices":[{"message":{"role":"assistant","function_call":{"name":"read","arguments":` + quoteTestJSON(t, args) + `}}}]}`},
		{"Responses", `{"object":"response","output":[{"type":"function_call","call_id":"call_1","name":"read","arguments":` + quoteTestJSON(t, args) + `}]}`},
		{"Anthropic Messages", `{"type":"message","content":[{"type":"tool_use","id":"call_1","name":"read","input":` + args + `}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var captured []string
			for i, input := range []string{" \n" + tc.body, " \n" + tc.body + "\n"} {
				engine := chatEngineWithOriginal(t, original)
				if i == 0 {
					captured = append(captured, string(engine.RestoreJSONBody([]byte(input))))
					continue
				}
				source := io.NopCloser(iotest.OneByteReader(strings.NewReader(input)))
				out, err := io.ReadAll(NewJSONRestoringReader(source, engine, 1<<20, 0))
				if err != nil {
					t.Fatal(err)
				}
				captured = append(captured, string(out))
			}
			if strings.TrimSpace(captured[0]) != strings.TrimSpace(captured[1]) || !strings.HasPrefix(captured[1], " \n") ||
				!strings.HasSuffix(captured[1], "\n") {
				t.Fatalf("chunked JSON differed from a complete response: %q", captured)
			}

			var doc any
			d := json.NewDecoder(strings.NewReader(captured[1]))
			d.UseNumber()
			if err := d.Decode(&doc); err != nil {
				t.Fatal(err)
			}

			var restoredArgs any
			obj := doc.(map[string]any)
			switch {
			case obj["choices"] != nil:
				msg := obj["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
				if raw, ok := msg["tool_calls"].([]any); ok {
					call := raw[0].(map[string]any)
					if call["id"] != "call_1" {
						t.Fatalf("call ID changed: %v", call["id"])
					}
					restoredArgs = call["function"].(map[string]any)["arguments"]
				} else {
					restoredArgs = msg["function_call"].(map[string]any)["arguments"]
				}
			case obj["output"] != nil:
				restoredArgs = obj["output"].([]any)[0].(map[string]any)["arguments"]
			default:
				restoredArgs = obj["content"].([]any)[0].(map[string]any)["input"]
			}
			if inner, ok := restoredArgs.(string); ok {
				d := json.NewDecoder(strings.NewReader(inner))
				d.UseNumber()
				if err := d.Decode(&restoredArgs); err != nil {
					t.Fatal(err)
				}
			}
			arg := restoredArgs.(map[string]any)
			if arg["path"] != original || arg["number"] != json.Number("9007199254740993") {
				t.Fatalf("tool arguments changed: %v", arg)
			}
		})
	}
}

func quoteTestJSON(t *testing.T, value string) string {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestJSONRestoringReaderPreservesDocumentSeparatorsAndBound(t *testing.T) {
	for _, separator := range []string{"\r\n", "\x1e"} {
		t.Run(quoteTestJSON(t, separator), func(t *testing.T) {
			engine := chatEngine(t)
			recordSeparator := separator[len(separator)-1]
			doc := `{"text":"` + testPlaceholder + `"}`
			large := `{"oversized":"` + strings.Repeat("x", 300) + `","text":"` + testPlaceholder + `"}`
			input := separator + doc + separator + doc + separator + large + "\n"
			source := io.NopCloser(bytes.NewBufferString(input))
			out, err := io.ReadAll(NewJSONRestoringReader(source, engine, 128, recordSeparator))
			if err != nil {
				t.Fatal(err)
			}
			restored := `{"text":"` + testOriginal + `"}`
			want := separator + restored + separator + restored + separator + large + "\n"
			if string(out) != want {
				t.Fatalf("output = %q, want %q", out, want)
			}
		})
	}
}

func TestJSONRestoringReaderPreservesTransportError(t *testing.T) {
	doc := `{"text":"` + testPlaceholder + `"}`
	restored := `{"text":"` + testOriginal + `"}`
	for _, tc := range []struct {
		name, input, want string
		limit             int64
	}{
		{"complete", doc, restored, 1024},
		{"multiple", doc + "\n" + doc, restored + "\n" + restored, 1024},
		{"truncated", doc[:len(doc)-1], doc[:len(doc)-1], 1024},
		{"invalid suffix", doc + "\n{!}", restored + "\n{!}", 1024},
		{"oversized", doc, doc, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := &finalReadError{Reader: strings.NewReader(tc.input)}
			reader := NewJSONRestoringReader(io.NopCloser(upstream), chatEngine(t), tc.limit, 0)
			out, err := io.ReadAll(reader)
			if string(out) != tc.want || err != errInterruptedResponse {
				t.Fatalf("read = %q, %v; want %q, %v", out, err, tc.want, errInterruptedResponse)
			}
		})
	}
}

var errInterruptedResponse = errors.New("synthetic transport interruption")

type finalReadError struct {
	*strings.Reader
}

func (r *finalReadError) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 && r.Len() == 0 {
		return n, errInterruptedResponse
	}
	return n, err
}

func TestJSONToolInputCanUseProtocolTypeNamesAsData(t *testing.T) {
	engine := chatEngineWithOriginal(t, toolArgumentOriginal)
	for _, kind := range []string{"tool_use", "function_call", "function"} {
		t.Run(kind, func(t *testing.T) {
			body := `{"type":"tool_use","name":"read","input":{"type":"` + kind + `","path":"` + testPlaceholder + `"}}`
			want := `{"type":"tool_use","name":"read","input":{"type":"` + kind + `","path":` + quoteTestJSON(t, toolArgumentOriginal) + `}}`
			if got := engine.RestoreJSONBody([]byte(body)); !json.Valid(got) || !bytes.Contains(got, []byte(`"path":`+quoteTestJSON(t, toolArgumentOriginal))) {
				t.Fatalf("body = %s, expected the same values as %s", got, want)
			}
		})
	}
}

func TestFramedJSONResumesAfterInvalidRecord(t *testing.T) {
	doc := `{"text":"` + testPlaceholder + `"}`
	restored := `{"text":"` + testOriginal + `"}`
	for _, separator := range []byte{'\n', 0x1e} {
		for _, invalid := range []string{
			`{"text":`, `{"broken" !}`, `{"large":"` + strings.Repeat("x", 300) + `"}`,
		} {
			frame := func(a, b string) string {
				if separator == '\n' {
					return a + "\r\n" + invalid + "\r\n" + b + "\r\n"
				}
				rs := string(separator)
				return rs + a + "\n" + rs + invalid + "\n" + rs + b + "\n"
			}
			input := frame(doc, doc)
			want := frame(restored, restored)
			for _, reader := range []io.Reader{strings.NewReader(input), iotest.OneByteReader(strings.NewReader(input))} {
				r := NewJSONRestoringReader(io.NopCloser(reader), chatEngine(t), 120, separator)
				got, err := io.ReadAll(r)
				if err != nil || string(got) != want {
					t.Fatalf("separator = %d: got %q, want %q, error = %v", separator, got, want, err)
				}
			}
		}
	}
}
