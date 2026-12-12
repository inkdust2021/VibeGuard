package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"io"
	"testing"
	"testing/iotest"

	"github.com/andybalholm/brotli"
)

func TestResponseCompression(t *testing.T) {
	const document = "{\"content\":\"synthetic fixture 文件\"}\n"

	// zstd-compressed document, fixed so this test needs no external encoder.
	zstdFixture, err := base64.StdEncoding.DecodeString("KLUv/QRYOQEAeyJjb250ZW50Ijoic3ludGhldGljIGZpeHR1cmUg5paH5Lu2In0KgGbYRg==")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(document)
	for _, tc := range []struct {
		name, encoding string
		wire, want     []byte
		decode         bool
	}{
		{"zstd", "zstd", zstdFixture, payload, true},
		{"gzip", "gzip", compressFixture(t, "gzip", payload), payload, true},
		{"zlib deflate", "deflate", compressFixture(t, "zlib", payload), payload, true},
		{"raw deflate", "deflate", compressFixture(t, "raw", payload), payload, true},
		{"brotli", "br", compressFixture(t, "br", payload), payload, true},
		{"layered", "gzip, br", compressFixture(t, "br", compressFixture(t, "gzip", payload)), payload, true},
		{"layered raw deflate", "deflate, gzip", compressFixture(t, "gzip", compressFixture(t, "raw", payload)), payload, true},
		{"invalid gzip header", "gzip", payload, payload, false},
		{"invalid inner gzip header", "gzip, br", compressFixture(t, "br", payload), compressFixture(t, "br", payload), false},
		{"unknown inner encoding", "fixture-codec, gzip", compressFixture(t, "gzip", payload), compressFixture(t, "gzip", payload), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, upstream := range []io.Reader{bytes.NewReader(tc.wire), iotest.OneByteReader(bytes.NewReader(tc.wire))} {
				body, decoded := decompressBody(io.NopCloser(upstream), tc.encoding)
				got, err := io.ReadAll(body)
				if closeErr := body.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				if err != nil || decoded != tc.decode || !bytes.Equal(got, tc.want) {
					t.Fatalf("decoded = %t, bytes = %d, error = %v; want decoded = %t and %d matching bytes",
						decoded, len(got), err, tc.decode, len(tc.want))
				}
			}
		})
	}
}

func compressFixture(t *testing.T, coding string, input []byte) []byte {
	t.Helper()
	var output bytes.Buffer
	var writer io.WriteCloser
	switch coding {
	case "gzip":
		writer = gzip.NewWriter(&output)
	case "br":
		writer = brotli.NewWriter(&output)
	case "zlib":
		writer = zlib.NewWriter(&output)
	case "raw":
		var err error
		writer, err = flate.NewWriter(&output, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unexpected fixture encoding %q", coding)
	}
	if _, err := writer.Write(input); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
