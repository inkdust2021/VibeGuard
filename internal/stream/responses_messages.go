package stream

import (
	"encoding/json"

	"github.com/inkdust2021/vibeguard/internal/restore"
)

// ResponsesMessageRestorer restores one complete WebSocket message at a time.
// It keeps the inner JSON state of tool arguments between messages on a connection.
type ResponsesMessageRestorer struct {
	engine *restore.Engine
	tools  toolArgumentStreams
}

func NewResponsesMessageRestorer(engine *restore.Engine) *ResponsesMessageRestorer {
	return &ResponsesMessageRestorer{engine: engine}
}

func (r *ResponsesMessageRestorer) Restore(payload []byte) []byte {
	obj, ok := decodeJSONObject(payload)
	if !ok {
		if json.Valid(payload) {
			return r.engine.RestoreJSONBody(payload)
		}
		return r.engine.Restore(payload)
	}

	kind, _ := obj["type"].(string)
	switch kind {
	case "response.created", "response.completed", "response.failed", "response.incomplete":
		r.tools = nil

	case "response.output_item.added", "response.output_item.done":
		item, _ := obj["item"].(map[string]any)
		if item["type"] == "function_call" {
			id, _ := item["id"].(string)
			channel := responseToolChannel(obj, id)
			if kind == "response.output_item.added" {
				name, _ := item["name"].(string)
				r.tools.get(channel, r.engine).addName(name)
			} else {
				delete(r.tools, channel)
			}
		}

	case "response.function_call_arguments.delta":
		if delta, ok := obj["delta"].(string); ok {
			id, _ := obj["item_id"].(string)
			out := r.tools.get(responseToolChannel(obj, id), r.engine).Feed(delta)
			return replaceMessageString(payload, obj, "delta", delta, out)
		}

	case "response.function_call_arguments.done":
		id, _ := obj["item_id"].(string)
		channel := responseToolChannel(obj, id)
		name, _ := obj["name"].(string)
		if name == "" && r.tools[channel] != nil {
			name = r.tools[channel].name
		}
		delete(r.tools, channel)
		if args, ok := obj["arguments"].(string); ok {
			out := r.engine.RestoreToolArguments(args, name)
			return replaceMessageString(payload, obj, "arguments", args, out)
		}
	}

	return r.engine.RestoreJSONBody(payload)
}

func replaceMessageString(payload []byte, obj map[string]any, key, before, after string) []byte {
	if before == after {
		return payload
	}
	obj[key] = after
	out, _ := json.Marshal(obj)
	return out
}
