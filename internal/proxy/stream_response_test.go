package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/elazarl/goproxy"
	"github.com/inkdust2021/vibeguard/internal/config"
)

func TestChunkedJSONResponseIsFlushed(t *testing.T) {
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
	if !looksLikeSSEPrefix([]byte("\ufeffdata: {\"type\":\"message_start\"}\n\n")) {
		t.Fatal("SSE prefix with an initial BOM was not recognized")
	}
}
