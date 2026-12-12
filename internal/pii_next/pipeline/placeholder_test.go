package pipeline

import (
	"strings"
	"testing"
	"time"

	"github.com/inkdust2021/vibeguard/internal/pii_next/rulelist"
	"github.com/inkdust2021/vibeguard/internal/restore"
	"github.com/inkdust2021/vibeguard/internal/session"
)

func TestPipelineNeverWrapsExistingPlaceholder(t *testing.T) {
	rec, err := rulelist.Parse(strings.NewReader("regex ENV (?:^|[^A-Z0-9_])[A-Z0-9_]*TOKEN=([^\\s]{6,})\n"), rulelist.ParseOptions{Name: "t", Priority: 50})
	if err != nil {
		t.Fatal(err)
	}
	p := New(session.NewManager(time.Hour, 100), "__VG_", rec)
	first, ms := p.RedactWithMatches([]byte("API_TOKEN=hunter2-FAKE-canary"))
	if len(ms) != 1 {
		t.Fatalf("first pass matches = %d", len(ms))
	}
	second, ms := p.RedactWithMatches(first)
	if len(ms) != 0 || string(second) != string(first) {
		t.Fatalf("placeholder re-redacted: %q -> %q", first, second)
	}
}

func TestPipelineRedactsAroundExistingPlaceholders(t *testing.T) {
	rec, err := rulelist.Parse(strings.NewReader("regex LABEL LABEL=(\\S+)\n"), rulelist.ParseOptions{Name: "test", Priority: 50})
	if err != nil {
		t.Fatal(err)
	}
	s := session.NewManager(time.Hour, 100)
	defer s.Close()
	p := New(s, "__VG_", rec)
	restorer := restore.NewEngine(s, "__VG_")
	first, _ := p.RedactWithMatches([]byte("LABEL=recorded"))
	token := strings.TrimPrefix(string(first), "LABEL=")
	input := "LABEL=left-" + token + "-middle-" + token + "-right"

	got, matches := p.RedactWithMatches([]byte(input))
	if len(matches) != 3 || strings.Count(string(got), token) != 2 {
		t.Fatalf("want two existing placeholders and three new matches, got %q with %d new matches", got, len(matches))
	}
	if next, ms := p.RedactWithMatches(got); len(ms) != 0 || string(next) != string(got) {
		t.Fatalf("second pass changed placeholder sequence: %q -> %q", got, next)
	}
	if restored := restorer.RestoreString(string(got)); restored != "LABEL=left-recorded-middle-recorded-right" {
		t.Fatalf("round trip = %q", restored)
	}
}
