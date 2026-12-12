package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elazarl/goproxy"
	"github.com/inkdust2021/vibeguard/internal/config"
)

func newStreamResponseTestServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("VIBEGUARD_CONFIG", filepath.Join(dir, "config.yaml"))

	cfg := config.NewManager()
	t.Cleanup(func() { _ = cfg.Close() })
	if err := cfg.Update(func(c *config.Config) {
		c.Proxy.InterceptMode = "global"
		c.Session.WALEnabled = false
		c.Patterns.RuleLists = nil
	}); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(cfg, nil, "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Stop)
	return server
}

func TestChunkedJSONResponseIsFlushed(t *testing.T) {
	server := newStreamResponseTestServer(t)
	const placeholder = "__VG_PATH_02468ace1234__"
	server.session.Register(placeholder, "fixture.txt")
	server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		body := `{"file":"` + placeholder + `"}` + "\n"
		return req, &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"application/x-ndjson"}},
			ContentLength: -1,
			Body:          io.NopCloser(strings.NewReader(body)),
		}
	})

	w := httptest.NewRecorder()
	server.proxy.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://fixture.test/v1/responses", nil))
	if w.Code != http.StatusOK || !w.Flushed || w.Body.String() != "{\"file\":\"fixture.txt\"}\n" {
		t.Fatalf("status = %d, flushed = %t, body = %q", w.Code, w.Flushed, w.Body)
	}
}

func TestSSESniffAcceptsInitialUTF8BOM(t *testing.T) {
	if !sniffSSE(bufio.NewReader(strings.NewReader("\ufeffdata: {\"type\":\"message_start\"}\n\n"))) {
		t.Fatal("SSE prefix with an initial BOM was not recognized")
	}
}

func TestResponseWithUnknownContentEncodingRemainsOpaque(t *testing.T) {
	server := newStreamResponseTestServer(t)
	const placeholder = "__VG_PATH_02468ace1234__"
	server.session.Register(placeholder, "fixture.txt")
	const body = `{"file":"` + placeholder + `"}`
	server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		return req, &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type":     {"application/json"},
				"Content-Encoding": {"fixture-codec"},
			},
			ContentLength: int64(len(body)),
			Body:          io.NopCloser(strings.NewReader(body)),
		}
	})
	w := httptest.NewRecorder()
	server.proxy.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://fixture.test/v1/responses", nil))
	if w.Header().Get("Content-Encoding") != "fixture-codec" || w.Body.String() != body {
		t.Fatalf("encoded response changed: %q, %q", w.Header().Get("Content-Encoding"), w.Body.Bytes())
	}
}

func TestRequestDecodeKeepsEncodingWhenDecodedBodyIsNotUTF8(t *testing.T) {
	server := newStreamResponseTestServer(t)
	var encoded bytes.Buffer
	zipper := gzip.NewWriter(&encoded)
	if _, err := zipper.Write([]byte{0xff, 0x00, 0xfd}); err != nil {
		t.Fatal(err)
	}
	if err := zipper.Close(); err != nil {
		t.Fatal(err)
	}
	forwarded := false
	server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		forwarded = true
		body, err := io.ReadAll(req.Body)
		if err != nil || !bytes.Equal(body, encoded.Bytes()) || req.Header.Get("Content-Encoding") != "gzip" {
			t.Errorf("forwarded bytes = %d, encoding = %q, error = %v", len(body), req.Header.Get("Content-Encoding"), err)
		}
		return req, &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody}
	})
	req := httptest.NewRequest(http.MethodPost, "http://fixture.test/v1/responses", bytes.NewReader(encoded.Bytes()))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	server.proxy.ServeHTTP(httptest.NewRecorder(), req)
	if !forwarded {
		t.Fatal("request did not reach the upstream handler")
	}
}

func TestSSECompatibilityFlushesShortFirstEvent(t *testing.T) {
	const canary = `temporary "quoted" fixture`
	const placeholder = "__VG_PATH_02468ace1234__"
	for _, contentType := range []string{"", "Text/Event-Stream; Charset=UTF-8"} {
		t.Run(contentType, func(t *testing.T) {
			server := newStreamResponseTestServer(t)
			if err := server.config.Update(func(c *config.Config) {
				c.Patterns.Keywords = []config.KeywordPattern{{Value: canary, Category: "TEST"}}
			}); err != nil {
				t.Fatal(err)
			}
			server.ReloadFromConfig()
			server.session.Register(placeholder, canary)

			w := httptest.NewRecorder()
			flushedBeforeMoreData := false
			server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
				headers := make(http.Header)
				if contentType != "" {
					headers.Set("Content-Type", contentType)
				}
				source := io.MultiReader(strings.NewReader(
					"\ufeffdata: {\"type\":\"response.refusal.done\",\"refusal\":\""+placeholder+"\"}\n\n",
				), streamReadFunc(func([]byte) (int, error) {
					flushedBeforeMoreData = w.Flushed
					return 0, io.EOF
				}))
				return req, &http.Response{
					StatusCode: http.StatusOK, Header: headers, ContentLength: -1, Body: io.NopCloser(source),
				}
			})
			body := `{"input":"temporary \"quoted\" fixture"}`
			req := httptest.NewRequest(http.MethodPost, "http://fixture.test/v1/responses", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			server.proxy.ServeHTTP(w, req)
			out := strings.TrimSpace(strings.TrimPrefix(w.Body.String(), "data: "))
			var event struct{ Refusal string }
			err := json.Unmarshal([]byte(out), &event)
			if !flushedBeforeMoreData || err != nil || event.Refusal != canary {
				t.Fatalf("first event = %q, flushed = %t, decode error = %v", out, flushedBeforeMoreData, err)
			}
		})
	}
}

type streamReadFunc func([]byte) (int, error)

func (f streamReadFunc) Read(p []byte) (int, error) { return f(p) }

func TestLayeredContentEncodingAcrossMultipleFields(t *testing.T) {
	server := newStreamResponseTestServer(t)
	const canary = "VG-SYNTHETIC-LAYERED-ENCODING"
	if err := server.config.Update(func(c *config.Config) {
		c.Patterns.Keywords = []config.KeywordPattern{{Value: canary, Category: "TEST"}}
	}); err != nil {
		t.Fatal(err)
	}
	server.ReloadFromConfig()
	encode := func(payload []byte) []byte {
		return compressFixture(t, "br", compressFixture(t, "gzip", payload))
	}
	server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		var request struct{ Input string }
		err := json.NewDecoder(req.Body).Decode(&request)
		if err != nil || len(req.Header.Values("Content-Encoding")) != 0 || !strings.HasPrefix(request.Input, "__VG_TEST_") {
			t.Errorf("request did not decode and redact: encoding = %v, error = %v", req.Header.Values("Content-Encoding"), err)
		}
		raw, _ := json.Marshal(map[string]string{"output": request.Input})
		wire := encode(raw)
		return req, &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type":     {"application/json"},
				"Content-Encoding": {"gzip", "br"},
			},
			ContentLength: int64(len(wire)),
			Body:          io.NopCloser(bytes.NewReader(wire)),
		}
	})
	req := httptest.NewRequest(http.MethodPost, "http://fixture.test/v1/responses", bytes.NewReader(encode([]byte(`{"input":"`+canary+`"}`))))
	req.Header.Set("Content-Type", "application/json")
	req.Header["Content-Encoding"] = []string{"gzip", "br"}
	w := httptest.NewRecorder()
	server.proxy.ServeHTTP(w, req)
	var response struct{ Output string }
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Output != canary || len(w.Header().Values("Content-Encoding")) != 0 {
		t.Fatalf("response did not decode and restore: encoding = %v, err = %v", w.Header().Values("Content-Encoding"), err)
	}
}

func TestProxyPreservesHEADRepresentationHeaders(t *testing.T) {
	server := newStreamResponseTestServer(t)
	server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		return req, &http.Response{
			StatusCode: http.StatusOK,
			Header: http.Header{
				"Content-Type":   {"application/json"},
				"Content-Length": {"193"},
			},
			ContentLength: 193,
			Body:          http.NoBody,
		}
	})
	w := httptest.NewRecorder()
	server.proxy.ServeHTTP(w, httptest.NewRequest(http.MethodHead, "http://fixture.test/v1/responses", nil))
	if w.Header().Get("Content-Length") != "193" || w.Body.Len() != 0 {
		t.Fatalf("HEAD changed representation metadata: length = %q, bytes = %d", w.Header().Get("Content-Length"), w.Body.Len())
	}
}

func TestProxyRestoresSmallRecordAfterOversizedFixedLengthRecord(t *testing.T) {
	server := newStreamResponseTestServer(t)
	const placeholder = "__VG_PATH_02468ace1234__"
	server.session.Register(placeholder, "fixture.txt")
	oversized := `"` + strings.Repeat("x", maxTextBodyBytes) + "\"\n"
	const final = `{"file":"` + placeholder + "\"}\n"
	server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		return req, &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"application/x-ndjson"}},
			ContentLength: int64(len(oversized) + len(final)),
			Body:          io.NopCloser(io.MultiReader(strings.NewReader(oversized), strings.NewReader(final))),
		}
	})
	w := httptest.NewRecorder()
	server.proxy.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://fixture.test/v1/responses", nil))
	const want = "{\"file\":\"fixture.txt\"}\n"
	data := w.Body.Bytes()
	if len(data) != len(oversized)+len(want) || !bytes.Equal(data[:len(oversized)], []byte(oversized)) || string(data[len(oversized):]) != want {
		t.Fatalf("large first record or final restored record changed: total bytes = %d", len(data))
	}
}

func TestInFlightResponseUsesRequestConfigSnapshot(t *testing.T) {
	server := newStreamResponseTestServer(t)
	const canary = "VG-SYNTHETIC-RELOAD-FIXTURE"
	if err := server.config.Update(func(c *config.Config) {
		c.Patterns.Keywords = []config.KeywordPattern{{Value: canary, Category: "TEST"}}
	}); err != nil {
		t.Fatal(err)
	}
	server.ReloadFromConfig()
	server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		var request struct{ Input string }
		if err := json.NewDecoder(req.Body).Decode(&request); err != nil || !strings.HasPrefix(request.Input, "__VG_TEST_") {
			t.Fatalf("request did not use original redaction settings: %v", err)
		}
		if err := server.config.Update(func(c *config.Config) {
			c.Proxy.PlaceholderPrefix = "__AFTER_RELOAD_"
			c.Proxy.InterceptMode = "targets"
			c.Targets = nil
		}); err != nil {
			t.Fatal(err)
		}
		server.ReloadFromConfig()
		raw, _ := json.Marshal(map[string]string{"output": request.Input})
		return req, &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": {"application/json"}},
			ContentLength: int64(len(raw)),
			Body:          io.NopCloser(bytes.NewReader(raw)),
		}
	})
	req := httptest.NewRequest(http.MethodPost, "http://fixture.test/v1/responses", strings.NewReader(`{"input":"`+canary+`"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	server.proxy.ServeHTTP(w, req)
	var response struct{ Output string }
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Output != canary {
		t.Fatalf("response after reload did not restore the request's placeholder: %q, %v", w.Body.Bytes(), err)
	}
}

func TestJSONRequestMediaTypesApplyStructuredToolRedaction(t *testing.T) {
	server := newStreamResponseTestServer(t)
	const canary = "VG-SYNTHETIC-VENDOR-JSON"
	if err := server.config.Update(func(c *config.Config) {
		c.Patterns.Keywords = []config.KeywordPattern{{Value: canary, Category: "TEST"}}
	}); err != nil {
		t.Fatal(err)
	}
	server.ReloadFromConfig()
	server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		var request struct {
			Metadata struct{ Note string }
			Input    []struct{ Input string }
		}
		err := json.NewDecoder(req.Body).Decode(&request)
		if err != nil || len(request.Input) != 1 || !strings.HasPrefix(request.Input[0].Input, "__VG_TEST_") || request.Metadata.Note != canary {
			t.Errorf("tool input or protocol metadata changed incorrectly for %q: %v", req.Header.Get("Content-Type"), err)
		}
		return req, &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody}
	})
	const body = `{"metadata":{"note":"` + canary + `"},"input":[{"type":"custom_tool_call","name":"read","input":"` + canary + `"}]}`
	for _, contentType := range []string{"application/json", "Application/JSON; charset=UTF-8", "application/vnd.fixture+json"} {
		req := httptest.NewRequest(http.MethodPost, "http://fixture.test/v1/responses", strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		server.proxy.ServeHTTP(httptest.NewRecorder(), req)
	}
}

func TestRequestsCanReuseTheSameToolValueAfterPrefixReload(t *testing.T) {
	server := newStreamResponseTestServer(t)
	const canary = "VG-SYNTHETIC-SAME-VALUE"
	if err := server.config.Update(func(c *config.Config) {
		c.Patterns.Keywords = []config.KeywordPattern{{Value: canary, Category: "TEST"}}
	}); err != nil {
		t.Fatal(err)
	}
	server.ReloadFromConfig()
	server.proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		var request struct{ Input string }
		if err := json.NewDecoder(req.Body).Decode(&request); err != nil || request.Input == canary {
			t.Fatalf("request did not send a placeholder: %v", err)
		}
		raw, _ := json.Marshal(map[string]string{"output": request.Input})
		return req, &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			ContentLength: int64(len(raw)), Body: io.NopCloser(bytes.NewReader(raw)),
		}
	})
	for _, prefix := range []string{"__VG_", "__VG_NEXT_", "__VG_"} {
		if err := server.config.Update(func(c *config.Config) { c.Proxy.PlaceholderPrefix = prefix }); err != nil {
			t.Fatal(err)
		}
		server.ReloadFromConfig()
		req := httptest.NewRequest(http.MethodPost, "http://fixture.test/v1/responses", strings.NewReader(`{"input":"`+canary+`"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.proxy.ServeHTTP(w, req)
		var response struct{ Output string }
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || response.Output != canary {
			t.Fatalf("prefix %q: response = %q, error = %v", prefix, w.Body.Bytes(), err)
		}
	}
}
