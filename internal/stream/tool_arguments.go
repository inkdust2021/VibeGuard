package stream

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
		if input, ok := block["input"]; ok {
			block["input"] = r.restoreJSONStrings(input)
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
		r.finishToolDelta(responseToolChannel(obj, id))
		r.restoreArgumentString(obj)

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
		if item["type"] == "function_call" && kind == "response.output_item.done" {
			id, _ := item["id"].(string)
			r.finishToolDelta(responseToolChannel(obj, id))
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
	if r.toolArguments == nil {
		r.toolArguments = make(map[toolArgumentChannel]*textStreamRestorer)
	}
	state := r.toolArguments[channel]
	if state == nil {
		state = newTextStreamRestorer(r.restorer)
		state.restore = r.restorer.RestoreJSONString
		r.toolArguments[channel] = state
	}
	r.stageDelta(parsed, obj, loc, state)
}

func (r *SSERestoringReader) finishToolDelta(channel toolArgumentChannel) {
	// Flush into the original delta when it is still pending. Complete JSON
	// arguments already released their last bytes before the stop event.
	r.flushPendingDelta(r.pendingDelta != nil && r.pendingDelta.restorer == r.toolArguments[channel])
	delete(r.toolArguments, channel)
}

func (r *SSERestoringReader) restoreArgumentString(obj map[string]any) {
	if args, ok := obj["arguments"].(string); ok {
		obj["arguments"] = string(r.restorer.RestoreJSONString([]byte(args)))
	}
}

func (r *SSERestoringReader) restoreResponseItem(item map[string]any) bool {
	switch item["type"] {
	case "function_call":
		r.restoreArgumentString(item)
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
