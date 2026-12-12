package promptredact

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/inkdust2021/vibeguard/internal/redact"
	"github.com/inkdust2021/vibeguard/internal/restore"
	"github.com/inkdust2021/vibeguard/internal/session"
)

func TestRedactJSONBodyToolPayloads(t *testing.T) {
	const canary = "VG_SYNTHETIC_PRIVATE_VALUE"
	for _, tc := range []struct {
		name, body string
	}{
		{"Chat Completions tool arguments", `{"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"record","arguments":"{\"value\":\"VG_SYNTHETIC_PRIVATE_VALUE\"}"}}]}]}`},
		{"legacy Chat Completions arguments", `{"messages":[{"role":"assistant","function_call":{"name":"record","arguments":"{\"value\":\"VG_SYNTHETIC_PRIVATE_VALUE\"}"}}]}`},
		{"truncated Chat Completions arguments", `{"messages":[{"role":"assistant","function_call":{"name":"record","arguments":"{\"value\":\"VG_SYNTHETIC_PRIVATE_VALUE"}}]}`},
		{"Responses function arguments", `{"input":[{"type":"function_call","call_id":"call_1","name":"record","arguments":"{\"value\":\"VG_SYNTHETIC_PRIVATE_VALUE\"}"}]}`},
		{"Responses function output", `{"input":[{"type":"function_call_output","call_id":"call_1","output":"VG_SYNTHETIC_PRIVATE_VALUE"}]}`},
		{"Responses output parts", `{"input":[{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"VG_SYNTHETIC_PRIVATE_VALUE"},{"type":"input_image","image_url":"https://example.invalid/image"}]}]}`},
		{"Responses custom input", `{"input":[{"type":"custom_tool_call","call_id":"call_1","name":"record","input":"VG_SYNTHETIC_PRIVATE_VALUE"}]}`},
		{"Responses custom output", `{"input":[{"type":"custom_tool_call_output","call_id":"call_1","output":"VG_SYNTHETIC_PRIVATE_VALUE"}]}`},
		{"Claude tool use input", `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"call_1","name":"record","input":{"values":["VG_SYNTHETIC_PRIVATE_VALUE"]}}]}]}`},
		{"Claude result string", `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_1","content":"VG_SYNTHETIC_PRIVATE_VALUE"}]}]}`},
		{"Claude result parts", `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_1","content":[{"type":"text","text":"VG_SYNTHETIC_PRIVATE_VALUE"},{"type":"image","source":{"type":"base64","data":"aW1hZ2U="}}]}]}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sess := session.NewManager(time.Hour, 100)
			t.Cleanup(sess.Close)
			eng := redact.NewEngine(sess, "__VG_")
			eng.AddKeyword(canary, "PRIVATE")
			out, matches, changed, err := RedactJSONBody(eng, []byte(tc.body))
			if err != nil || !changed || len(matches) != 1 {
				t.Fatalf("changed = %v, matches = %d, error = %v", changed, len(matches), err)
			}
			if !json.Valid(out) || strings.Contains(string(out), canary) || !strings.Contains(string(out), "__VG_PRIVATE_") {
				t.Fatalf("invalid redacted payload: %s", out)
			}
			for _, text := range []string{"call_1", "record", "https://example.invalid/image", "aW1hZ2U="} {
				if strings.Contains(tc.body, text) && !strings.Contains(string(out), text) {
					t.Fatalf("protocol field changed: %q", text)
				}
			}
		})
	}
}

func TestRedactJSONBodyDecodesFunctionArguments(t *testing.T) {
	sess := session.NewManager(time.Hour, 100)
	t.Cleanup(sess.Close)
	eng := redact.NewEngine(sess, "__VG_")
	if err := eng.AddRegex(`LABEL=(\S+)`, "PRIVATE"); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"messages":[{"role":"assistant","function_call":{"name":"record","arguments":"{\"nested\":[{\"value\":\"LABEL=quoted\\\"value\\\\here\",\"number\":9007199254740993}],\"keep\":true}"}}]}`)
	out, matches, changed, err := RedactJSONBody(eng, body)
	if err != nil || !changed || len(matches) != 1 || matches[0].Original != `quoted"value\here` {
		t.Fatalf("changed = %v, matches = %+v, error = %v", changed, matches, err)
	}
	var message struct {
		Messages []struct {
			FunctionCall struct{ Arguments string } `json:"function_call"`
		}
	}
	if err := json.Unmarshal(out, &message); err != nil {
		t.Fatal(err)
	}
	var args struct {
		Nested []struct {
			Value  string
			Number json.Number
		}
		Keep bool
	}
	if err := json.Unmarshal([]byte(message.Messages[0].FunctionCall.Arguments), &args); err != nil {
		t.Fatal(err)
	}
	if len(args.Nested) != 1 || args.Nested[0].Value != "LABEL="+matches[0].Placeholder ||
		args.Nested[0].Number != "9007199254740993" || !args.Keep {
		t.Fatalf("decoded arguments changed shape or values: %+v", args)
	}
}

func TestRedactJSONBodyPreservesToolProtocolFields(t *testing.T) {
	sess := session.NewManager(time.Hour, 100)
	t.Cleanup(sess.Close)
	eng := redact.NewEngine(sess, "__VG_")
	eng.AddKeyword("VG_SYNTHETIC_PRIVATE_VALUE", "PRIVATE")
	body := []byte(`{"model":"VG_SYNTHETIC_PRIVATE_VALUE","metadata":{"output":"VG_SYNTHETIC_PRIVATE_VALUE"},"tools":[{"type":"function","function":{"name":"VG_SYNTHETIC_PRIVATE_VALUE","parameters":{"properties":{"dummy":{"description":"VG_SYNTHETIC_PRIVATE_VALUE"}}}}}],"input":[{"type":"function_call_output","call_id":"VG_SYNTHETIC_PRIVATE_VALUE","output":"safe"},{"type":"unrelated","output":"VG_SYNTHETIC_PRIVATE_VALUE"}],"messages":[{"role":"assistant","tool_calls":[{"id":"VG_SYNTHETIC_PRIVATE_VALUE","type":"function","function":{"name":"VG_SYNTHETIC_PRIVATE_VALUE","arguments":"{\"VG_SYNTHETIC_PRIVATE_VALUE\":\"safe\"}"}}]},{"role":"user","content":[{"type":"image","source":{"data":"VG_SYNTHETIC_PRIVATE_VALUE"}},{"type":"unrelated","content":"VG_SYNTHETIC_PRIVATE_VALUE"}]}]}`)
	out, matches, changed, err := RedactJSONBody(eng, body)
	if err != nil || changed || len(matches) != 0 || string(out) != string(body) {
		t.Fatalf("protocol fields changed: changed = %v, matches = %d, error = %v", changed, len(matches), err)
	}
}

func TestRedactJSONBodyKeepsFunctionArgumentFormattingAndDuplicateKeys(t *testing.T) {
	sess := session.NewManager(time.Hour, 100)
	t.Cleanup(sess.Close)
	eng := redact.NewEngine(sess, "__VG_")
	eng.AddKeyword("VG_SYNTHETIC_PRIVATE_VALUE", "PRIVATE")
	const args = `{ "value" : "VG_SYNTHETIC_PRIVATE_VALUE", "value": "safe", "array" : [9e1000, "VG_SYNTHETIC_PRIVATE_VALUE"] }`
	body, err := json.Marshal(map[string]any{"input": []any{map[string]any{
		"type": "function_call", "name": "record", "arguments": args,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	out, matches, changed, err := RedactJSONBody(eng, body)
	if err != nil || !changed || len(matches) != 2 {
		t.Fatalf("changed = %v, matches = %d, error = %v", changed, len(matches), err)
	}

	var request struct {
		Input []struct{ Arguments string }
	}
	if err := json.Unmarshal(out, &request); err != nil {
		t.Fatal(err)
	}
	want := strings.ReplaceAll(args, "VG_SYNTHETIC_PRIVATE_VALUE", matches[0].Placeholder)
	if got := request.Input[0].Arguments; got != want {
		t.Fatalf("arguments = %q, want %q", got, want)
	}
}

func TestRedactBashHistoryUsesDecodedLiteralArguments(t *testing.T) {
	const canary = "VG-SYNTHETIC O'Brien.txt"
	command := "cat -- '/tmp/VG-SYNTHETIC O'\\''Brien.txt'"
	for _, api := range []string{"Chat Completions", "Responses", "Anthropic Messages"} {
		t.Run(api, func(t *testing.T) {
			sess := session.NewManager(time.Hour, 100)
			t.Cleanup(sess.Close)
			eng := redact.NewEngine(sess, "__VG_")
			eng.AddKeyword(canary, "PRIVATE")
			args, err := json.Marshal(map[string]string{"command": command})
			if err != nil {
				t.Fatal(err)
			}
			var req map[string]any
			switch api {
			case "Chat Completions":
				req = map[string]any{"messages": []any{map[string]any{"role": "assistant", "tool_calls": []any{
					map[string]any{"type": "function", "id": "call_1", "function": map[string]any{"name": "Bash", "arguments": string(args)}},
				}}}}
			case "Responses":
				req = map[string]any{"input": []any{map[string]any{
					"type": "function_call", "name": "Bash", "call_id": "call_1", "arguments": string(args),
				}}}
			case "Anthropic Messages":
				req = map[string]any{"messages": []any{map[string]any{"role": "assistant", "content": []any{
					map[string]any{"type": "tool_use", "name": "Bash", "id": "call_1", "input": map[string]any{"command": command}},
				}}}}
			}
			body, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			out, matches, changed, err := RedactJSONBody(eng, body)
			if err != nil || !changed || len(matches) != 1 || matches[0].Original != canary {
				t.Fatalf("escaped value was not redacted: changed = %v, matches = %+v, error = %v", changed, matches, err)
			}
			if !json.Valid(out) || strings.Contains(string(out), "Brien.txt") || !strings.Contains(string(out), "__VG_PRIVATE_") ||
				!strings.Contains(string(out), "call_1") {
				t.Fatalf("tool history = %s", out)
			}
		})
	}
}

func TestRedactBashHistoryUsesDecodedANSIQuotedArguments(t *testing.T) {
	const canary = "VG-SYNTHETIC O'Brien.txt"
	const command = `printf '%s' $'VG-SYNTHETIC O\'Brien.txt'`
	sess := session.NewManager(time.Hour, 100)
	t.Cleanup(sess.Close)
	eng := redact.NewEngine(sess, "__VG_")
	eng.AddKeyword(canary, "PRIVATE")
	out, matches := redactBashCommand(eng, command)
	if len(matches) != 1 || matches[0].Original != canary || strings.Contains(string(out), "Brien.txt") {
		t.Fatalf("ANSI-quoted literal was not redacted: %q, %+v", out, matches)
	}
}

func TestRedactBashHistoryKeepsExpansionsBesideRestoredLiteral(t *testing.T) {
	const canary = `VG-SYNTHETIC a"b\c.txt`
	const placeholder = "__VG_PRIVATE_02468ace1234__"
	sess := session.NewManager(time.Hour, 100)
	t.Cleanup(sess.Close)
	sess.Register(placeholder, canary)
	eng := redact.NewEngine(sess, "__VG_")
	eng.AddKeyword(canary, "PRIVATE")
	const source = `printf '%s' "$HOME/` + placeholder + `/${suffix}"`
	payload, err := json.Marshal(map[string]string{"command": source})
	if err != nil {
		t.Fatal(err)
	}
	out := restore.NewEngine(sess, "__VG_").RestoreToolArguments(string(payload), "Bash")
	var args map[string]string
	if err := json.Unmarshal([]byte(out), &args); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(args["command"], placeholder) {
		t.Fatal("literal was not restored")
	}
	wire, matches := redactBashCommand(eng, args["command"])
	if len(matches) != 1 || matches[0].Original != canary || strings.Contains(string(wire), "VG-SYNTHETIC") ||
		!strings.Contains(string(wire), "$HOME") || !strings.Contains(string(wire), "${suffix}") {
		t.Fatalf("escaped literal or expansion was corrupted: %q, %+v", wire, matches)
	}
}

func TestRedactBashHistoryKeepsLeadingEscapeWithItsLiteral(t *testing.T) {
	const canary = `"fixture.txt`
	const placeholder = "__VG_PRIVATE_02468ace1234__"
	sess := session.NewManager(time.Hour, 100)
	t.Cleanup(sess.Close)
	sess.Register(placeholder, canary)
	eng := redact.NewEngine(sess, "__VG_")
	eng.AddKeyword(canary, "PRIVATE")
	const source = `printf '%s' "` + placeholder + `"`
	restorer := restore.NewEngine(sess, "__VG_")
	payload, err := json.Marshal(map[string]string{"command": source})
	if err != nil {
		t.Fatal(err)
	}
	first := restorer.RestoreToolArguments(string(payload), "Bash")
	var args map[string]string
	if err := json.Unmarshal([]byte(first), &args); err != nil {
		t.Fatal(err)
	}

	redacted, matches := redactBashCommand(eng, args["command"])
	if len(matches) != 1 || strings.Contains(string(redacted), "fixture.txt") ||
		strings.Contains(string(redacted), "\\"+matches[0].Placeholder) {
		t.Fatalf("escaped filename was not replaced as a whole: %q, %+v", redacted, matches)
	}
}
