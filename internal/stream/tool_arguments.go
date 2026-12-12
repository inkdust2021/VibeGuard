package stream

import "github.com/inkdust2021/vibeguard/internal/restore"

type toolArgumentChannel struct {
	anthropic bool
	index     int
	itemID    string
}

func responseToolChannel(obj map[string]any, id string) toolArgumentChannel {
	index := intField(obj["output_index"], -1)
	if index >= 0 {
		return toolArgumentChannel{index: index}
	}
	return toolArgumentChannel{index: -1, itemID: id}
}

// Anthropic and Responses stream serialized JSON inside their SSE JSON.
// Decode the outer event before restoring and escape replacements for the inner JSON.
func (r *SSERestoringReader) handleToolArgumentEvent(parsed parsedEvent, obj map[string]any, kind string) bool {
	switch kind {
	case "content_block_delta":
		delta, _ := obj["delta"].(map[string]any)
		if _, ok := delta["partial_json"].(string); !ok {
			return false
		}
		channel := toolArgumentChannel{anthropic: true, index: intField(obj["index"], -1)}
		r.stageToolDelta(parsed, obj, deltaTextLocation{root: "delta", nested: "partial_json"}, channel)
		return true

	case "content_block_start":
		block, _ := obj["content_block"].(map[string]any)
		if block["type"] != "tool_use" {
			return false
		}
		r.flushPendingDelta(false)
		name, _ := block["name"].(string)
		channel := toolArgumentChannel{anthropic: true, index: intField(obj["index"], -1)}
		r.toolArguments.get(channel, r.restorer).addName(name)
		if input, ok := block["input"]; ok {
			block["input"], _ = r.restorer.RestoreToolInput(input, name)
		}

	case "content_block_stop":
		channel := toolArgumentChannel{anthropic: true, index: intField(obj["index"], -1)}
		if r.toolArguments[channel] == nil {
			return false
		}
		r.finishToolDelta(channel)

	case "response.function_call_arguments.delta":
		if _, ok := obj["delta"].(string); !ok {
			return false
		}
		id, _ := obj["item_id"].(string)
		r.stageToolDelta(parsed, obj, deltaTextLocation{root: "delta"}, responseToolChannel(obj, id))
		return true

	case "response.function_call_arguments.done":
		id, _ := obj["item_id"].(string)
		channel := responseToolChannel(obj, id)
		name := r.finishToolDelta(channel)
		r.restoreArgumentString(obj, name)

	case "response.output_text.done":
		r.flushPendingDelta(r.pendingTextDelta())
		if text, ok := obj["text"].(string); ok {
			obj["text"] = r.restorer.RestoreString(text)
		}

	case "response.content_part.added", "response.content_part.done":
		part, _ := obj["part"].(map[string]any)
		if part["type"] != "output_text" {
			return false
		}
		r.flushPendingDelta(kind == "response.content_part.done" && r.pendingTextDelta())
		obj["part"] = r.restoreJSONStrings(part)

	case "response.output_item.added", "response.output_item.done":
		item, _ := obj["item"].(map[string]any)
		if !r.restoreResponseItem(item) {
			return false
		}
		if item["type"] == "function_call" {
			id, _ := item["id"].(string)
			channel := responseToolChannel(obj, id)
			if kind == "response.output_item.done" {
				r.finishToolDelta(channel)
			} else {
				name, _ := item["name"].(string)
				r.toolArguments.get(channel, r.restorer).addName(name)
				r.flushPendingDelta(false)
			}
		} else {
			r.flushPendingDelta(kind == "response.output_item.done" && r.pendingTextDelta())
		}

	case "response.completed", "response.incomplete", "response.failed":
		response, _ := obj["response"].(map[string]any)
		output, _ := response["output"].([]any)
		if len(output) == 0 {
			return false
		}
		r.flushPendingDelta(true)
		r.flushChatAll()
		for i, raw := range output {
			item, _ := raw.(map[string]any)
			if !r.restoreResponseItem(item) {
				output[i] = r.restoreJSONStrings(raw)
			}
		}

	default:
		return false
	}
	r.outBuf.Write(parsed.withObject(obj).emit(""))
	return true
}

func (r *SSERestoringReader) stageToolDelta(parsed parsedEvent, obj map[string]any, loc deltaTextLocation, channel toolArgumentChannel) {
	r.stageDelta(parsed, obj, loc, r.toolArguments.get(channel, r.restorer))
}

type toolArgumentStreams map[toolArgumentChannel]*toolArgumentRestorer

func (m *toolArgumentStreams) get(channel toolArgumentChannel, engine *restore.Engine) *toolArgumentRestorer {
	if *m == nil {
		*m = make(toolArgumentStreams)
	}
	state := (*m)[channel]
	if state == nil {
		state = newToolArgumentRestorer(engine)
		(*m)[channel] = state
	}
	return state
}

func (r *SSERestoringReader) finishToolDelta(channel toolArgumentChannel) string {
	state := r.toolArguments[channel]
	// Flush into the original delta when it is still pending. Complete JSON
	// arguments already released their last bytes before the stop event.
	r.flushPendingDelta(r.pendingDelta != nil && r.pendingDelta.restorer == state)
	delete(r.toolArguments, channel)
	if state == nil {
		return ""
	}
	return state.name
}

func (r *SSERestoringReader) restoreArgumentString(obj map[string]any, name string) {
	if args, ok := obj["arguments"].(string); ok {
		obj["arguments"] = r.restorer.RestoreToolArguments(args, name)
	}
}

func (r *SSERestoringReader) restoreResponseItem(item map[string]any) bool {
	switch item["type"] {
	case "function_call":
		name, _ := item["name"].(string)
		r.restoreArgumentString(item, name)
	case "message":
		if content, ok := item["content"]; ok {
			item["content"] = r.restoreJSONStrings(content)
		}
	default:
		return false
	}
	return true
}

// Structured input and ordinary output strings only need outer JSON escaping.
func (r *SSERestoringReader) restoreJSONStrings(value any) any {
	switch v := value.(type) {
	case string:
		return r.restorer.RestoreString(v)
	case []any:
		for i, item := range v {
			v[i] = r.restoreJSONStrings(item)
		}
	case map[string]any:
		for key, item := range v {
			v[key] = r.restoreJSONStrings(item)
		}
	}
	return value
}
