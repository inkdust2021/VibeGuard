package stream

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"

	"github.com/inkdust2021/vibeguard/internal/restore"
)

// JSONRestoringReader restores complete JSON values from a chunked HTTP body.
// It preserves separators between values and limits buffering to one document.
type JSONRestoringReader struct {
	upstream    jsonBodySource
	source      io.Reader
	record      *jsonRecordSource
	restorer    *restore.Engine
	maxBytes    int64
	input       bytes.Buffer
	output      bytes.Buffer
	limit       *io.LimitedReader
	decoder     *json.Decoder
	offset      int64
	passthrough io.Reader
}

func NewJSONRestoringReader(upstream io.ReadCloser, restorer *restore.Engine, maxBytes int64, recordSeparator byte) *JSONRestoringReader {
	r := &JSONRestoringReader{upstream: jsonBodySource{ReadCloser: upstream}, restorer: restorer, maxBytes: maxBytes}
	r.source = &r.upstream
	if recordSeparator != 0 {
		r.record = &jsonRecordSource{reader: bufio.NewReader(r.source), separator: recordSeparator}
		r.source = r.record
	}
	r.limit = &io.LimitedReader{R: io.TeeReader(r.source, &r.input)}
	r.decoder = json.NewDecoder(r.limit)
	return r
}

func (r *JSONRestoringReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.output.Len() > 0 {
		return r.output.Read(p)
	}
	if r.passthrough == nil {
		r.limit.N = r.maxBytes + 1 - int64(r.input.Len())
		var raw json.RawMessage
		err := r.decoder.Decode(&raw)
		size := r.decoder.InputOffset() - r.offset
		if err == nil && size <= r.maxBytes {
			r.offset += size
			consumed := r.input.Next(int(size))
			r.output.Write(consumed[:len(consumed)-len(raw)])
			r.output.Write(r.restorer.RestoreJSONBody(raw))
			return r.output.Read(p)
		}
		// Pass through malformed or oversized data until the next record
		// delimiter, or the end of the body if there is no framing.
		r.passthrough = io.MultiReader(&r.input, r.source)
	}

	n, err := r.passthrough.Read(p)
	if n == 0 && err == io.EOF && r.record != nil && r.record.atBoundary {
		separator, err := r.record.reader.ReadByte()
		if err != nil {
			return 0, err
		}
		r.record.atBoundary = false
		r.passthrough = nil
		r.offset = 0
		r.decoder = json.NewDecoder(r.limit)
		p[0] = separator
		return 1, nil
	}
	return n, err
}

func (r *JSONRestoringReader) Close() error {
	return r.upstream.Close()
}

// The decoder may consume bytes returned alongside an error without exposing
// that error. Replay it after buffered bytes have been delivered.
type jsonBodySource struct {
	io.ReadCloser
	err error
}

func (s *jsonBodySource) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.ReadCloser.Read(p)
	s.err = err
	return n, err
}

// jsonRecordSource exposes one record at a time to the decoder. A newline
// separates NDJSON, and an ASCII record separator starts each JSON-seq record.
type jsonRecordSource struct {
	reader     *bufio.Reader
	separator  byte
	atBoundary bool
}

func (s *jsonRecordSource) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if s.atBoundary {
		return 0, io.EOF
	}
	if _, err := s.reader.Peek(1); err != nil {
		return 0, err
	}
	available, _ := s.reader.Peek(min(len(p), s.reader.Buffered()))
	if i := bytes.IndexByte(available, s.separator); i >= 0 {
		if i == 0 {
			s.atBoundary = true
			return 0, io.EOF
		}
		p = p[:i]
	}
	return s.reader.Read(p)
}
