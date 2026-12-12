package restore

import (
	"bytes"
	"encoding/json"
	"strings"
)

// RestoreJSONBody restores strings in a complete JSON document. Function
// arguments are also JSON, so their replacement values need an inner escape.
func (e *Engine) RestoreJSONBody(body []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var obj any
	if err := dec.Decode(&obj); err != nil || len(bytes.TrimSpace(body[dec.InputOffset():])) != 0 {
		return body
	}
	obj, changed := e.restoreJSONValue(obj, false)
	if !changed {
		return body
	}
	result, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return result
}

func (e *Engine) restoreJSONValue(value any, toolInput bool) (any, bool) {
	changed := false
	switch v := value.(type) {
	case string:
		out := e.RestoreString(v)
		return out, out != v
	case []any:
		for i, item := range v {
			next, ch := e.restoreJSONValue(item, toolInput)
			v[i] = next
			changed = changed || ch
		}
	case map[string]any:
		// Tool input can have arbitrary keys, including protocol field names.
		if !toolInput {
			switch v["type"] {
			case "tool_use":
				return v, e.restoreToolInput(v)
			case "function_call":
				return v, e.restoreFunctionArguments(v)
			case "function":
				if call, ok := v["function"].(map[string]any); ok {
					return v, e.restoreFunctionArguments(call)
				}
			}
		}

		for key, item := range v {
			if !toolInput && key == "function_call" && v["role"] == "assistant" {
				if call, ok := item.(map[string]any); ok {
					ch := e.restoreFunctionArguments(call)
					changed = changed || ch
					continue
				}
			}
			next, ch := e.restoreJSONValue(item, toolInput)
			v[key] = next
			changed = changed || ch
		}
	}
	return value, changed
}

func (e *Engine) restoreFunctionArguments(call map[string]any) bool {
	args, ok := call["arguments"].(string)
	if !ok {
		return false
	}
	name, _ := call["name"].(string)
	out := e.RestoreToolArguments(args, name)
	if out == args {
		return false
	}
	call["arguments"] = out
	return true
}

// RestoreToolArguments handles serialized function arguments.
func (e *Engine) RestoreToolArguments(args, name string) string {
	if !IsBashTool(name) {
		return string(e.RestoreJSONString([]byte(args)))
	}
	dec := json.NewDecoder(strings.NewReader(args))
	dec.UseNumber()
	var input map[string]any
	if err := dec.Decode(&input); err != nil || strings.TrimSpace(args[dec.InputOffset():]) != "" {
		return args
	}
	value, changed := e.RestoreToolInput(input, name)
	if !changed {
		return args
	}
	out, err := json.Marshal(value)
	if err != nil {
		return args
	}
	return string(out)
}

// RestoreToolInput handles a decoded tool input. Bash's command string needs
// shell quoting as well as the outer JSON escaping done by the caller.
func (e *Engine) RestoreToolInput(input any, name string) (any, bool) {
	obj, ok := input.(map[string]any)
	if !ok || !IsBashTool(name) {
		return e.restoreJSONValue(input, true)
	}

	changed := false
	for key, value := range obj {
		if command, ok := value.(string); key == "command" && ok {
			out := e.restoreBash(command)
			obj[key] = out
			changed = changed || out != command
			continue
		}
		next, ch := e.restoreJSONValue(value, true)
		obj[key] = next
		changed = changed || ch
	}
	return obj, changed
}

func (e *Engine) restoreToolInput(block map[string]any) bool {
	input, ok := block["input"]
	if !ok {
		return false
	}
	name, _ := block["name"].(string)
	out, changed := e.RestoreToolInput(input, name)
	if changed {
		block["input"] = out
	}
	return changed
}
