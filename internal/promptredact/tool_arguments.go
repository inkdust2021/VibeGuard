package promptredact

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/inkdust2021/vibeguard/internal/redact"
	"github.com/inkdust2021/vibeguard/internal/restore"
)

func redactChatToolCalls(redactEng redact.Redactor, v any) (any, []redact.Match, bool, error) {
	calls, _ := v.([]any)
	var all []redact.Match
	for _, item := range calls {
		call, _ := item.(map[string]any)
		if kind := call["type"]; kind != nil && kind != "function" {
			continue
		}
		_, matches, _, err := redactFunctionCall(redactEng, call["function"])
		if err != nil {
			return v, nil, false, err
		}
		all = append(all, matches...)
	}
	return v, all, len(all) > 0, nil
}

func redactFunctionCall(redactEng redact.Redactor, v any) (any, []redact.Match, bool, error) {
	call, _ := v.(map[string]any)
	name, _ := call["name"].(string)
	value, matches, changed, err := redactSerializedToolArguments(redactEng, call["arguments"], name)
	if changed {
		call["arguments"] = value
	}
	return v, matches, changed, err
}

// Function arguments arrive as JSON serialized inside a string. Redacting the
// decoded values keeps broad rules from consuming delimiters. Copy other bytes
// verbatim so duplicate keys, numbers and formatting survive the rewrite.
func redactSerializedToolArguments(redactEng redact.Redactor, v any, name string) (any, []redact.Match, bool, error) {
	args, ok := v.(string)
	if !ok {
		return v, nil, false, nil
	}
	if !json.Valid([]byte(args)) {
		// Incomplete model output can still contain sensitive text.
		return redactPromptJSONStringValue(redactEng, args)
	}

	dec := json.NewDecoder(strings.NewReader(args))
	dec.UseNumber()
	var out strings.Builder
	var matches []redact.Match
	var stack []json.Delim
	var key string
	bash := restore.IsBashTool(name)
	copied := 0
	for {
		start := int(dec.InputOffset())
		token, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return v, nil, false, err
		}
		switch token := token.(type) {
		case json.Delim:
			switch token {
			case '{', '[':
				stack = append(stack, token)
				continue
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		case string:
			// A frame marked '{' is waiting for an object key. ':' marks
			// the following value, which may be a scalar or a container.
			if len(stack) > 0 && stack[len(stack)-1] == '{' {
				stack[len(stack)-1] = ':'
				if len(stack) == 1 {
					key = token
				}
				continue
			}
			var replacement []byte
			var ms []redact.Match
			if bash && len(stack) == 1 && stack[0] == ':' && key == "command" {
				replacement, ms = redactBashCommand(redactEng, token)
			} else {
				replacement, ms = redactEng.RedactWithMatches([]byte(token))
			}
			if len(ms) > 0 {
				end := int(dec.InputOffset())
				start += strings.IndexByte(args[start:end], '"')
				quoted, _ := json.Marshal(string(replacement))
				out.WriteString(args[copied:start])
				out.Write(quoted)
				copied = end
				matches = append(matches, ms...)
			}
		}
		if len(stack) > 0 && stack[len(stack)-1] == ':' {
			stack[len(stack)-1] = '{'
		}
	}
	if len(matches) == 0 {
		return v, nil, false, nil
	}
	out.WriteString(args[copied:])
	return out.String(), matches, true, nil
}

func redactToolInput(redactEng redact.Redactor, value any, name string) (any, []redact.Match) {
	obj, ok := value.(map[string]any)
	if !ok || !restore.IsBashTool(name) {
		return redactToolArgumentStrings(redactEng, value)
	}
	var all []redact.Match
	for key, item := range obj {
		if command, ok := item.(string); key == "command" && ok {
			out, matches := redactBashCommand(redactEng, command)
			if len(matches) > 0 {
				obj[key] = string(out)
			}
			all = append(all, matches...)
			continue
		}
		next, matches := redactToolArgumentStrings(redactEng, item)
		obj[key] = next
		all = append(all, matches...)
	}
	return obj, all
}

func redactToolArgumentStrings(redactEng redact.Redactor, value any) (any, []redact.Match) {
	var all []redact.Match
	switch v := value.(type) {
	case string:
		out, matches := redactEng.RedactWithMatches([]byte(v))
		if len(matches) > 0 {
			return string(out), matches
		}
	case []any:
		for i, item := range v {
			next, matches := redactToolArgumentStrings(redactEng, item)
			v[i] = next
			all = append(all, matches...)
		}
	case map[string]any:
		for key, item := range v {
			next, matches := redactToolArgumentStrings(redactEng, item)
			v[key] = next
			all = append(all, matches...)
		}
	}
	return value, all
}
