package stream

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"github.com/inkdust2021/vibeguard/internal/restore"
)

// SSERestoringReader wraps an io.ReadCloser and restores placeholders in SSE events.
//
// Key point: SSE streaming outputs from OpenAI-compatible APIs often deliver text as incremental "delta" fragments.
// Placeholders may be split across multiple SSE events, so "replace per event" can fail.
// This reader restores placeholders across delta events, while still keeping a whole-event fallback.
type SSERestoringReader struct {
	upstream io.ReadCloser
	restorer *restore.Engine
	buf      bytes.Buffer // accumulated bytes from upstream
	outBuf   bytes.Buffer // restored bytes ready for downstream
	readBuf  []byte       // reusable upstream read buffer
	readErr  error        // returned once buffered output has been read
	framing  sseEventFraming
	started  bool
	skipLF   bool // the previous event ended on a CR at the read boundary

	// pendingDelta stores the most recent delta event. On stream end, we flush the tail into it
	// to avoid losing buffered placeholder prefixes (e.g. the stream ends with "__V").
	pendingDelta *pendingDeltaEvent
	textRestorer *textStreamRestorer
	// chat holds per-channel restorers for Chat Completions streams (see chat_completions.go).
	chat *chatStreamState

	toolArguments map[toolArgumentChannel]*toolArgumentRestorer
}

// NewSSERestoringReader creates a new SSE restoring reader
func NewSSERestoringReader(upstream io.ReadCloser, restorer *restore.Engine) *SSERestoringReader {
	return &SSERestoringReader{
		upstream: upstream,
		restorer: restorer,
		readBuf:  make([]byte, 4096),
		// Treat this as a single text stream for now (common in Codex/Responses API).
		// If we need parallel outputs later (output_index/content_index), extend to a map.
		textRestorer: newTextStreamRestorer(restorer),
	}
}

// Read implements io.Reader
func (r *SSERestoringReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		// If we have restored bytes ready, return them
		if r.outBuf.Len() > 0 {
			return r.outBuf.Read(p)
		}

		if r.readErr != nil {
			return 0, r.readErr
		}

		// Read from upstream into internal buffer
		n, err := r.upstream.Read(r.readBuf)
		if n > 0 {
			data := r.readBuf[:n]
			if r.skipLF && data[0] == '\n' {
				data = data[1:]
			}
			r.skipLF = false
			r.buf.Write(data)
		}

		// Process complete SSE events, including mixed line endings.
		for {
			data := r.buf.Bytes()
			idx, sepLen := r.framing.delimiter(data)
			if idx == -1 {
				break // No complete event yet
			}

			// Extract complete event (including delimiter)
			event := r.buf.Next(idx + sepLen)
			r.framing = sseEventFraming{}
			r.skipLF = r.buf.Len() == 0 && event[len(event)-1] == '\r'
			r.handleEvent(event)
		}

		if err != nil {
			r.readErr = err
			r.flushPendingDelta(true)
			r.flushChatAll()
			if r.buf.Len() > 0 {
				// Fallback for bytes left without an event delimiter at the end of the stream.
				r.outBuf.Write(r.restorer.Restore(r.buf.Bytes()))
				r.buf.Reset()
			}
		}
	}
}

// Close implements io.Closer
func (r *SSERestoringReader) Close() error {
	return r.upstream.Close()
}

type pendingDeltaEvent struct {
	lineSep  []byte   // "\n" or "\r\n"
	eventSep []byte   // "\n\n" or "\r\n\r\n"
	before   [][]byte // non-data lines before the first data line
	after    [][]byte // non-data lines after data lines
	deltaLoc deltaTextLocation
	restorer deltaRestorer
	obj      map[string]any
}

func (e *pendingDeltaEvent) emit(extra string) []byte {
	if e == nil {
		return nil
	}
	if extra != "" {
		appendDeltaText(e.obj, e.deltaLoc, extra)
	}
	b, _ := json.Marshal(e.obj)
	return e.emitData(b)
}

func (e *pendingDeltaEvent) emitData(b []byte) []byte {
	var out bytes.Buffer
	for _, ln := range e.before {
		if len(ln) == 0 {
			continue
		}
		out.Write(ln)
		out.Write(e.lineSep)
	}
	// data may span multiple lines; emit single-line JSON for easier downstream parsing.
	out.Write([]byte("data: "))
	out.Write(b)
	out.Write(e.lineSep)
	for _, ln := range e.after {
		if len(ln) == 0 {
			continue
		}
		out.Write(ln)
		out.Write(e.lineSep)
	}
	out.Write(e.eventSep)
	return out.Bytes()
}

type deltaRestorer interface {
	Feed(string) string
	Flush() string
}

type textStreamRestorer struct {
	eng     *restore.Engine
	restore func([]byte) []byte
	buf     []byte
}

func newTextStreamRestorer(eng *restore.Engine) *textStreamRestorer {
	return &textStreamRestorer{eng: eng, restore: eng.Restore}
}

func (t *textStreamRestorer) Feed(fragment string) string {
	if fragment == "" {
		return ""
	}
	t.buf = append(t.buf, fragment...)

	cut := safeEmitCut(t.buf, t.eng)
	if cut <= 0 {
		return ""
	}

	// Copy out before compacting: Restore returns its input slice unchanged when nothing matched,
	// so `out` may alias t.buf and would be overwritten by the compaction below.
	out := string(t.restore(t.buf[:cut]))
	// Keep the tail (placeholder prefix or incomplete placeholder) and wait for the next fragment.
	t.buf = append(t.buf[:0], t.buf[cut:]...)
	return out
}

func (t *textStreamRestorer) Flush() string {
	if len(t.buf) == 0 {
		return ""
	}
	out := t.restore(t.buf)
	t.buf = t.buf[:0]
	return string(out)
}

func safeEmitCut(data []byte, eng *restore.Engine) int {
	if len(data) == 0 || eng == nil {
		return len(data)
	}
	prefixFullStr := eng.Prefix()
	if prefixFullStr == "" {
		return len(data)
	}
	prefixFull := []byte(prefixFullStr)
	prefixBareStr := strings.TrimLeft(prefixFullStr, "_")
	prefixBare := []byte(prefixBareStr)
	if len(prefixBare) == 0 {
		prefixBare = prefixFull
	}
	start := bytes.LastIndex(data, prefixFull)
	if !bytes.Equal(prefixBare, prefixFull) {
		// The bare form needs the same boundary as the restore engine. An
		// underscore before the bare prefix can be part of a category name.
		for search := data; ; {
			bare := bytes.LastIndex(search, prefixBare)
			if bare <= start {
				break
			}
			if bare == 0 || search[bare-1] != '_' {
				start = bare
				break
			}
			search = search[:bare]
		}
	}

	// A complete token owns its trailing "__". Only look for a partial
	// prefix in the bytes after that token.
	const defaultMaxTail = 512
	tailStart := 0
	if start >= 0 {
		// Custom categories can make registered tokens larger than the normal tail.
		tailLen := len(data) - start
		withinLimit := tailLen <= defaultMaxTail || tailLen <= eng.MaxPlaceholderLen()
		end, ok := eng.MatchAt(data, start)
		if ok {
			remainder := data[end:]
			hasSuffix := bytes.HasSuffix(data[start:end], []byte("__"))
			if !hasSuffix && withinLimit && len(remainder) <= 2 && len(bytes.Trim(remainder, "_")) == 0 {
				// The engine accepts a missing suffix, but the next chunk may complete it.
				return start
			}
			tailStart = end
		} else if withinLimit {
			return start
		}
	}

	// A complete placeholder can be followed by the start of another token.
	tail := data[tailStart:]
	partial := suffixPrefixLen(tail, prefixFull)
	if !bytes.Equal(prefixBare, prefixFull) {
		partial = max(partial, suffixPrefixLen(tail, prefixBare))
	}
	return len(data) - partial
}

func suffixPrefixLen(data, prefix []byte) int {
	if len(data) == 0 || len(prefix) <= 1 {
		return 0
	}
	max := len(prefix) - 1
	if max > len(data) {
		max = len(data)
	}
	for k := max; k > 0; k-- {
		if bytes.HasSuffix(data, prefix[:k]) {
			return k
		}
	}
	return 0
}

// sseEventFraming remembers how much of a partial event has been scanned.
type sseEventFraming struct {
	scanned   int
	lineStart int
	lastBreak int
}

func (f *sseEventFraming) delimiter(data []byte) (idx, sepLen int) {
	// A CR at the previous read boundary may have started a CRLF within a line.
	if f.scanned > 0 && f.scanned == f.lineStart && f.scanned < len(data) &&
		data[f.scanned-1] == '\r' && data[f.scanned] == '\n' {
		f.scanned++
		f.lineStart++
	}
	for f.scanned < len(data) {
		index, width := sseLineEnding(data[f.scanned:])
		if index < 0 {
			f.scanned = len(data)
			break
		}
		lineEnd := f.scanned + index
		f.scanned = lineEnd + width
		if lineEnd == f.lineStart && f.lineStart > 0 {
			return f.lastBreak, f.scanned - f.lastBreak
		}
		f.lastBreak = lineEnd
		f.lineStart = f.scanned
	}
	return -1, 0
}

func sseLineEnding(data []byte) (index, width int) {
	index = bytes.IndexAny(data, "\r\n")
	if index < 0 {
		return -1, 0
	}
	if data[index] == '\r' && index+1 < len(data) && data[index+1] == '\n' {
		return index, 2
	}
	return index, 1
}

// RestoringReader restores placeholders for arbitrary "continuous byte streams" (supports across chunk boundaries).
//
// Use cases:
//   - Upstream returns application/json but streams via chunked/long connections (non-standard SSE).
//     Reading all before restoring can cause long periods of no downstream output (appears "stuck").
//
// Note: this Reader does not attempt to understand JSON structure; it only does byte-level placeholder matching/restoring.
type RestoringReader struct {
	upstream  io.ReadCloser
	restorer  *restore.Engine
	readBuf   []byte
	outBuf    bytes.Buffer
	textState *textStreamRestorer
	flushed   bool
}

func NewRestoringReader(upstream io.ReadCloser, restorer *restore.Engine) *RestoringReader {
	return &RestoringReader{
		upstream:  upstream,
		restorer:  restorer,
		readBuf:   make([]byte, 4096),
		textState: newTextStreamRestorer(restorer),
	}
}

func (r *RestoringReader) Read(p []byte) (int, error) {
	for {
		if r.outBuf.Len() > 0 {
			return r.outBuf.Read(p)
		}

		n, err := r.upstream.Read(r.readBuf)
		if n > 0 {
			// Use the same "safe cut" strategy as SSE to avoid splitting placeholders across reads.
			if r.textState != nil {
				emitted := r.textState.Feed(string(r.readBuf[:n]))
				if emitted != "" {
					r.outBuf.WriteString(emitted)
				}
			} else {
				r.outBuf.Write(r.restorer.Restore(r.readBuf[:n]))
			}
		}

		if r.outBuf.Len() > 0 {
			return r.outBuf.Read(p)
		}

		if err != nil {
			// Flush tail (only once).
			if !r.flushed {
				r.flushed = true
				if r.textState != nil {
					if extra := r.textState.Flush(); extra != "" {
						r.outBuf.WriteString(extra)
					}
				}
			}
			if r.outBuf.Len() > 0 {
				return r.outBuf.Read(p)
			}
			return 0, err
		}
	}
}

func (r *RestoringReader) Close() error {
	return r.upstream.Close()
}

func (r *SSERestoringReader) flushPendingDelta(final bool) {
	if r.pendingDelta == nil {
		return
	}
	extra := ""
	if final && r.pendingDelta.restorer != nil {
		extra = r.pendingDelta.restorer.Flush()
	}
	r.outBuf.Write(r.pendingDelta.emit(extra))
	r.pendingDelta = nil
}

func (r *SSERestoringReader) handleEvent(event []byte) {
	if !r.started {
		r.started = true
		// SSE permits a single UTF-8 BOM at the beginning of the stream.
		event = bytes.TrimPrefix(event, []byte("\ufeff"))
	}
	if len(event) == 0 {
		return
	}

	parsed, ok := parseSSEEvent(event)
	if !ok {
		// If parsing fails, do a byte-level fallback restore.
		r.flushPendingDelta(false)
		r.outBuf.Write(r.restorer.Restore(event))
		return
	}

	obj, _ := decodeJSONObject(parsed.data)
	eventType, _ := obj["type"].(string)
	if eventType == "" {
		eventType = parsed.eventName
	}
	if obj != nil && r.handleToolArgumentEvent(parsed, obj, eventType) {
		return
	}

	// An item-level "done" can arrive between argument deltas for another item.
	streamEnd := bytes.Equal(bytes.TrimSpace(parsed.data), []byte("[DONE]")) ||
		eventType == "message_stop" || eventType == "response.completed" ||
		eventType == "response.incomplete" || eventType == "response.failed"
	if parsed.isTerminal || streamEnd {
		r.flushPendingDelta(streamEnd || r.pendingTextDelta())
		r.flushChatAll()
		r.writeFallbackEvent(event, parsed, obj != nil)
		return
	}

	// Chat Completions chunks carry no "delta" type and are handled per channel.
	if obj != nil && r.handleChatChunk(parsed, obj) {
		return
	}

	loc, isDelta := findTextDelta(parsed, obj)
	if !isDelta {
		r.flushPendingDelta(r.pendingTextDelta() && terminalByJSONType(obj))
		r.writeFallbackEvent(event, parsed, obj != nil)
		return
	}
	r.stageDelta(parsed, obj, loc, r.textRestorer)
}

func (r *SSERestoringReader) writeFallbackEvent(event []byte, parsed parsedEvent, structured bool) {
	if !structured {
		r.outBuf.Write(r.restorer.Restore(event))
		return
	}
	restored := r.restorer.RestoreJSONBody(parsed.data)
	if bytes.Equal(restored, parsed.data) {
		r.outBuf.Write(event)
		return
	}
	r.outBuf.Write(parsed.withObject(nil).emitData(restored))
}

func (r *SSERestoringReader) pendingTextDelta() bool {
	return r.pendingDelta != nil && r.pendingDelta.restorer == r.textRestorer
}

func (r *SSERestoringReader) stageDelta(parsed parsedEvent, obj map[string]any, loc deltaTextLocation, state deltaRestorer) {
	r.flushPendingDelta(false)
	text, _ := getDeltaText(obj, loc)
	setDeltaText(obj, loc, state.Feed(text))

	event := parsed.withObject(obj)
	event.deltaLoc = loc
	event.restorer = state
	r.pendingDelta = event
}

type parsedEvent struct {
	lineSep    []byte
	eventSep   []byte
	before     [][]byte
	after      [][]byte
	eventName  string
	data       []byte
	isTerminal bool
}

func (p parsedEvent) withObject(obj map[string]any) *pendingDeltaEvent {
	return &pendingDeltaEvent{
		lineSep: p.lineSep, eventSep: p.eventSep,
		before: p.before, after: p.after,
		obj: obj,
	}
}

func parseSSEEvent(event []byte) (parsedEvent, bool) {
	var p parsedEvent
	if len(event) == 0 {
		return p, false
	}

	// Determine separator style
	p.eventSep = []byte("\n\n")
	p.lineSep = []byte("\n")
	if bytes.HasSuffix(event, []byte("\r\n\r\n")) {
		p.eventSep = []byte("\r\n\r\n")
		p.lineSep = []byte("\r\n")
	}

	seenData := false
	var dataLines [][]byte

	for body := event; len(body) > 0; {
		index, width := sseLineEnding(body)
		ln := body
		if index >= 0 {
			ln, body = body[:index], body[index+width:]
		} else {
			body = nil
		}
		if len(ln) == 0 {
			continue
		}

		if bytes.HasPrefix(ln, []byte("event:")) {
			p.eventName = strings.TrimSpace(string(ln[len("event:"):]))
		}

		if bytes.HasPrefix(ln, []byte("data:")) {
			seenData = true
			d := ln[len("data:"):]
			if len(d) > 0 && d[0] == ' ' {
				d = d[1:]
			}
			dataLines = append(dataLines, d)
			continue
		}

		// A pending delta can outlive the input buffer holding this event.
		if !seenData {
			p.before = append(p.before, bytes.Clone(ln))
		} else {
			p.after = append(p.after, bytes.Clone(ln))
		}
	}

	p.data = bytes.Join(dataLines, []byte("\n"))
	dataTrim := bytes.TrimSpace(p.data)

	// Terminal detection: keep it permissive to avoid losing buffered tail.
	if bytes.Equal(dataTrim, []byte("[DONE]")) {
		p.isTerminal = true
		return p, true
	}
	lowerName := strings.ToLower(p.eventName)
	if strings.Contains(lowerName, "done") || strings.Contains(lowerName, "completed") || strings.Contains(lowerName, "complete") {
		p.isTerminal = true
		return p, true
	}

	return p, true
}

type deltaTextLocation struct {
	root   string
	nested string // optional
}

func getDeltaText(obj map[string]any, loc deltaTextLocation) (string, bool) {
	if obj == nil || loc.root == "" {
		return "", false
	}
	v, ok := obj[loc.root]
	if !ok {
		return "", false
	}
	if loc.nested == "" {
		s, ok := v.(string)
		return s, ok
	}
	m, ok := v.(map[string]any)
	if !ok {
		return "", false
	}
	s, ok := m[loc.nested].(string)
	return s, ok
}

func setDeltaText(obj map[string]any, loc deltaTextLocation, text string) bool {
	if obj == nil || loc.root == "" {
		return false
	}
	v, ok := obj[loc.root]
	if loc.nested == "" {
		obj[loc.root] = text
		return true
	}
	if !ok {
		return false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	m[loc.nested] = text
	return true
}

func appendDeltaText(obj map[string]any, loc deltaTextLocation, extra string) bool {
	if extra == "" {
		return true
	}
	cur, ok := getDeltaText(obj, loc)
	if !ok {
		return false
	}
	return setDeltaText(obj, loc, cur+extra)
}

// decodeJSONObject decodes with UseNumber so integers (created, token counts) round-trip exactly.
func decodeJSONObject(data []byte) (map[string]any, bool) {
	dataTrim := bytes.TrimSpace(data)
	if len(dataTrim) == 0 || dataTrim[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(dataTrim))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || dec.InputOffset() != int64(len(dataTrim)) {
		return nil, false
	}
	return obj, true
}

func findTextDelta(p parsedEvent, obj map[string]any) (deltaTextLocation, bool) {
	typ, _ := obj["type"].(string)
	if !strings.Contains(strings.ToLower(p.eventName), "delta") && !strings.Contains(strings.ToLower(typ), "delta") {
		return deltaTextLocation{}, false
	}

	if _, ok := obj["delta"].(string); ok {
		return deltaTextLocation{root: "delta"}, true
	}
	if m, ok := obj["delta"].(map[string]any); ok {
		if _, ok := m["text"].(string); ok {
			return deltaTextLocation{root: "delta", nested: "text"}, true
		}
	}
	return deltaTextLocation{}, false
}

func terminalByJSONType(obj map[string]any) bool {
	typ, _ := obj["type"].(string)
	l := strings.ToLower(typ)
	return strings.Contains(l, "done") || strings.Contains(l, "completed") || strings.Contains(l, "complete")
}
