package stream

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/inkdust2021/vibeguard/internal/restore"
)

// JSONRestoringReader restores complete JSON values from a chunked HTTP body.
// It preserves separators between values and limits buffering to one document.
type JSONRestoringReader struct {
	upstream    jsonBodySource
	restorer    *restore.Engine
	maxBytes    int64
	input       bytes.Buffer
	output      bytes.Buffer
	limit       *io.LimitedReader
	decoder     *json.Decoder
	offset      int64
	passthrough io.Reader
}

func NewJSONRestoringReader(upstream io.ReadCloser, restorer *restore.Engine, maxBytes int64, recordSeparated bool) *JSONRestoringReader {
	r := &JSONRestoringReader{upstream: jsonBodySource{ReadCloser: upstream}, restorer: restorer, maxBytes: maxBytes}
	source := io.TeeReader(&r.upstream, &r.input)
	if recordSeparated {
		source = jsonSequenceSource{source: source}
	}
	r.limit = &io.LimitedReader{R: source}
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
	if r.passthrough != nil {
		return r.passthrough.Read(p)
	}

	r.limit.N = r.maxBytes + 1 - int64(r.input.Len())
	var raw json.RawMessage
	err := r.decoder.Decode(&raw)
	size := r.decoder.InputOffset() - r.offset
	if err != nil || size > r.maxBytes {
		// Preserve already-read bytes when a document is incomplete, invalid or oversized.
		r.passthrough = io.MultiReader(&r.input, &r.upstream)
		return r.passthrough.Read(p)
	}
	r.offset += size
	consumed := r.input.Next(int(size))
	r.output.Write(consumed[:len(consumed)-len(raw)])
	r.output.Write(r.restorer.RestoreJSONBody(raw))
	return r.output.Read(p)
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

// JSON text sequences prefix each document with an ASCII record separator.
// The decoder sees whitespace there while the output retains the original byte.
type jsonSequenceSource struct {
	source io.Reader
}

func (s jsonSequenceSource) Read(p []byte) (int, error) {
	n, err := s.source.Read(p)
	for i, b := range p[:n] {
		if b == 0x1e {
			p[i] = ' '
		}
	}
	return n, err
}
