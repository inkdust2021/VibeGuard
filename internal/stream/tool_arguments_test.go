package stream

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"testing/iotest"
)

const toolArgumentOriginal = `a"b\c`

func toolSSE(t *testing.T, kind string, fields map[string]any) string {
	t.Helper()
	fields["type"] = kind
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("event: %s\ndata: %s\n\n", kind, b)
}

func toolSSEObjects(t *testing.T, events ...string) []map[string]any {
	t.Helper()
	upstream := iotest.OneByteReader(strings.NewReader(strings.Join(events, "")))
	out := readChatStream(t, upstream, chatEngineWithOriginal(t, toolArgumentOriginal))
	var objects []map[string]any
	var event string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "event: ") {
			event = strings.TrimPrefix(line, "event: ")
		}
		if !strings.HasPrefix(line, "data: {") {
			continue
		}
		obj, ok := decodeJSONObject([]byte(strings.TrimPrefix(line, "data: ")))
		if !ok {
			t.Fatalf("invalid SSE JSON: %s", line)
		}
		if event != obj["type"] {
			t.Fatalf("event header = %q, want %q", event, obj["type"])
		}
		objects = append(objects, obj)
	}
	return objects
}

func assertToolArgument(t *testing.T, arguments, want string) {
	t.Helper()
	var args map[string]string
	if err := json.Unmarshal([]byte(arguments), &args); err != nil || args["value"] != want {
		t.Fatalf("arguments = %q, want value %q, decode error = %v", arguments, want, err)
	}
}

func TestAnthropicToolArgumentsRestoreAcrossBlocks(t *testing.T) {
	delta := func(index int, fragment string) string {
		return toolSSE(t, "content_block_delta", map[string]any{
			"index": index,
			"delta": map[string]any{"type": "input_json_delta", "partial_json": fragment},
		})
	}
	stop := func(index int) string {
		return toolSSE(t, "content_block_stop", map[string]any{"index": index})
	}
	objs := toolSSEObjects(t,
		delta(0, `{"value":"`+testPlaceholder[:7]),
		delta(1, `{"value":"prefix-`+testPlaceholder[:10]),
		delta(0, testPlaceholder[7:]+`"}`),
		stop(0),
		delta(1, testPlaceholder[10:]+`-suffix"}`),
		stop(1),
		toolSSE(t, "message_stop", map[string]any{}),
	)
	args := map[int]string{}
	for _, obj := range objs {
		if obj["type"] != "content_block_delta" {
			continue
		}
		index := intField(obj["index"], -1)
		args[index] += obj["delta"].(map[string]any)["partial_json"].(string)
	}
	assertToolArgument(t, args[0], toolArgumentOriginal)
	assertToolArgument(t, args[1], "prefix-"+toolArgumentOriginal+"-suffix")
}

func TestAnthropicToolArgumentsSingleChunkAndInitialInput(t *testing.T) {
	objs := toolSSEObjects(t,
		toolSSE(t, "content_block_start", map[string]any{
			"index": 0, "content_block": map[string]any{"type": "tool_use", "id": "tool_1", "input": map[string]any{"value": testPlaceholder}},
		}),
		toolSSE(t, "content_block_stop", map[string]any{"index": 0}),
		toolSSE(t, "content_block_delta", map[string]any{
			"index": 1,
			"delta": map[string]any{"type": "input_json_delta", "partial_json": `{"value":"` + testPlaceholder + `"}`},
		}),
		toolSSE(t, "content_block_stop", map[string]any{"index": 1}),
	)
	if len(objs) != 4 {
		t.Fatalf("events = %d, want 4", len(objs))
	}
	block := objs[0]["content_block"].(map[string]any)
	if block["id"] != "tool_1" || block["input"].(map[string]any)["value"] != toolArgumentOriginal {
		t.Fatalf("initial tool input or ID corrupted: %v", block)
	}
	assertToolArgument(t, objs[2]["delta"].(map[string]any)["partial_json"].(string), toolArgumentOriginal)
}

func TestResponsesToolArgumentsRestoreAcrossItemsAndSnapshots(t *testing.T) {
	delta := func(index int, fragment string) string {
		return toolSSE(t, "response.function_call_arguments.delta", map[string]any{
			"output_index": index, "item_id": fmt.Sprintf("fc_%d", index), "delta": fragment,
			"sequence_number": json.Number("9007199254740993"),
		})
	}
	args0 := `{"value":"` + testPlaceholder + `"}`
	args1 := `{"value":"prefix-` + testPlaceholder + `"}`
	item := map[string]any{"id": "fc_1", "type": "function_call", "name": "record", "arguments": args1}
	objs := toolSSEObjects(t,
		delta(0, args0[:18]),
		delta(1, args1[:25]),
		toolSSE(t, "response.output_text.done", map[string]any{"output_index": 2, "text": testPlaceholder}),
		toolSSE(t, "response.content_part.done", map[string]any{
			"output_index": 2, "part": map[string]any{"type": "output_text", "text": testPlaceholder},
		}),
		toolSSE(t, "response.output_item.done", map[string]any{
			"output_index": 2, "item": map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": testPlaceholder}}},
		}),
		delta(0, args0[18:]),
		toolSSE(t, "response.function_call_arguments.done", map[string]any{"output_index": 0, "item_id": "fc_0", "arguments": args0}),
		delta(1, args1[25:]),
		toolSSE(t, "response.output_item.done", map[string]any{"output_index": 1, "item": item}),
		toolSSE(t, "response.completed", map[string]any{"response": map[string]any{
			"output": []any{item, map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": testPlaceholder}}}},
		}}),
	)

	args := map[int]string{}
	for _, obj := range objs {
		switch obj["type"] {
		case "response.function_call_arguments.delta":
			index := intField(obj["output_index"], -1)
			args[index] += obj["delta"].(string)
			if obj["sequence_number"] != json.Number("9007199254740993") {
				t.Fatalf("sequence number changed: %v", obj["sequence_number"])
			}
		case "response.function_call_arguments.done":
			assertToolArgument(t, obj["arguments"].(string), toolArgumentOriginal)
		case "response.output_text.done":
			if obj["text"] != toolArgumentOriginal {
				t.Fatalf("completed text = %q", obj["text"])
			}
		case "response.content_part.done":
			if text := obj["part"].(map[string]any)["text"]; text != toolArgumentOriginal {
				t.Fatalf("completed content part text = %q", text)
			}
		case "response.output_item.done":
			item := obj["item"].(map[string]any)
			if item["type"] == "message" {
				if text := item["content"].([]any)[0].(map[string]any)["text"]; text != toolArgumentOriginal {
					t.Fatalf("completed item text = %q", text)
				}
				continue
			}
			assertToolArgument(t, item["arguments"].(string), "prefix-"+toolArgumentOriginal)
			if item["id"] != "fc_1" || item["name"] != "record" {
				t.Fatalf("tool identity changed: %v", item)
			}
		case "response.completed":
			output := obj["response"].(map[string]any)["output"].([]any)
			assertToolArgument(t, output[0].(map[string]any)["arguments"].(string), "prefix-"+toolArgumentOriginal)
			if text := output[1].(map[string]any)["content"].([]any)[0].(map[string]any)["text"]; text != toolArgumentOriginal {
				t.Fatalf("response text = %q", text)
			}
		}
	}
	assertToolArgument(t, args[0], toolArgumentOriginal)
	assertToolArgument(t, args[1], "prefix-"+toolArgumentOriginal)
}

func TestToolArgumentsRestoreBashQuotingAcrossProtocols(t *testing.T) {
	const original = "O'Brien"
	const restored = "cat -- './O'\\''Brien.txt'"
	for _, protocol := range []string{"Anthropic", "Responses", "Chat Completions"} {
		t.Run(protocol, func(t *testing.T) {
			var events []string
			args := `{"command":"cat -- './` + testPlaceholder + `.txt'","metadata":9007199254740993}`
			var fragments []string
			// Include cuts inside the placeholder, the JSON quotes and the
			// closing brace so Bash restoration requires the entire object.
			for i := range args {
				fragments = append(fragments, args[i:i+1])
			}
			location := deltaTextLocation{}
			switch protocol {
			case "Anthropic":
				events = append(events, toolSSE(t, "content_block_start", map[string]any{
					"index": 0, "content_block": map[string]any{"type": "tool_use", "name": "Bash", "input": map[string]any{}},
				}))
				for _, part := range fragments {
					events = append(events, toolSSE(t, "content_block_delta", map[string]any{
						"index": 0, "delta": map[string]any{"type": "input_json_delta", "partial_json": part},
					}))
				}
				events = append(events, toolSSE(t, "content_block_stop", map[string]any{"index": 0}))
				location = deltaTextLocation{root: "delta", nested: "partial_json"}

			case "Responses":
				events = append(events, toolSSE(t, "response.output_item.added", map[string]any{
					"output_index": 0, "item": map[string]any{"type": "function_call", "name": "Bash", "arguments": ""},
				}))
				for _, part := range fragments {
					events = append(events, toolSSE(t, "response.function_call_arguments.delta", map[string]any{"output_index": 0, "delta": part}))
				}
				events = append(events, toolSSE(t, "response.function_call_arguments.done", map[string]any{"output_index": 0, "arguments": args}))
				location = deltaTextLocation{root: "delta"}

			case "Chat Completions":
				call := func(fn map[string]any) string {
					return chunk(t, map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": fn}}}, nil)
				}
				events = append(events, call(map[string]any{"name": "Ba", "arguments": ""}), call(map[string]any{"name": "sh"}))
				for _, part := range fragments {
					events = append(events, call(map[string]any{"arguments": part}))
				}
				events = append(events, chunk(t, map[string]any{}, "tool_calls"))
			}

			out := readChatStream(t, iotest.OneByteReader(strings.NewReader(strings.Join(events, ""))), chatEngineWithOriginal(t, original))
			if protocol == "Chat Completions" {
				_, got := collect(t, out)
				assertBashArguments(t, got, restored)
				return
			}
			var received strings.Builder
			for _, line := range strings.Split(out, "\n") {
				if !strings.HasPrefix(line, "data: {") {
					continue
				}
				obj, ok := decodeJSONObject([]byte(strings.TrimPrefix(line, "data: ")))
				if !ok {
					t.Fatalf("malformed SSE: %q", line)
				}
				if delta, ok := getDeltaText(obj, location); ok {
					received.WriteString(delta)
				}
				if obj["type"] == "response.function_call_arguments.done" {
					assertBashArguments(t, obj["arguments"].(string), restored)
				}
			}
			assertBashArguments(t, received.String(), restored)
		})
	}
}

func assertBashArguments(t *testing.T, args, restored string) {
	t.Helper()
	var parsed struct {
		Command  string
		Metadata json.Number
	}
	if err := json.Unmarshal([]byte(args), &parsed); err != nil || parsed.Command != restored || parsed.Metadata != "9007199254740993" {
		t.Fatalf("arguments = %q, want command %q and exact metadata, error = %v", args, restored, err)
	}
}

func TestToolArgumentsRestoreWithSSELineEndings(t *testing.T) {
	for _, tc := range []struct {
		name, lineEnd, eventEnd string
	}{
		{"LF", "\n", "\n\n"},
		{"CRLF", "\r\n", "\r\n\r\n"},
		{"mixed LF then CRLF", "\n", "\n\r\n"},
		{"CR only", "\r", "\r\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			makeEvent := func(part string) string {
				event := toolSSE(t, "content_block_delta", map[string]any{
					"index": 0, "delta": map[string]any{"type": "input_json_delta", "partial_json": part},
				})
				return strings.ReplaceAll(strings.TrimSuffix(event, "\n\n"), "\n", tc.lineEnd) + tc.eventEnd
			}
			wire := makeEvent(`{"value":"`+testPlaceholder[:7]) + makeEvent(testPlaceholder[7:]+`"}`)
			out := readChatStream(t, iotest.OneByteReader(strings.NewReader(wire)), chatEngineWithOriginal(t, toolArgumentOriginal))
			out = strings.ReplaceAll(strings.ReplaceAll(out, "\r\n", "\n"), "\r", "\n")
			var args strings.Builder
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "data: {") {
					obj, ok := decodeJSONObject([]byte(strings.TrimPrefix(line, "data: ")))
					if !ok {
						t.Fatalf("malformed SSE: %q", line)
					}
					args.WriteString(obj["delta"].(map[string]any)["partial_json"].(string))
				}
			}
			assertToolArgument(t, args.String(), toolArgumentOriginal)
		})
	}
}

func TestSSEJSONFallbackEscapesRestoredStrings(t *testing.T) {
	for _, kind := range []string{"response.refusal.done", "response.reasoning_summary_part.added"} {
		t.Run(kind, func(t *testing.T) {
			objs := toolSSEObjects(t, "id: 111\n"+toolSSE(t, kind, map[string]any{
				"refusal": testPlaceholder, "sequence_number": json.Number("9007199254740993"),
			}))
			if len(objs) != 1 || objs[0]["refusal"] != toolArgumentOriginal || objs[0]["sequence_number"] != json.Number("9007199254740993") {
				t.Fatalf("fallback event changed meaning: %v", objs)
			}
		})
	}
}
