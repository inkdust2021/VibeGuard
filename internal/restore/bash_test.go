package restore

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/inkdust2021/vibeguard/internal/session"
)

func TestRestoreBashKeepsLiteralArguments(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("Bash is not installed")
	}
	const token = "__VG_PATH_02468ace1234__"
	const original = "O'Brien \"notes\" \\ $label.txt"
	manager := session.NewManager(time.Hour, 10)
	t.Cleanup(manager.Close)
	manager.Register(token, original)
	engine := NewEngine(manager, "__VG_")

	for _, tc := range []struct {
		name, command string
	}{
		{"single quoted", "printf '%s' './" + token + "'"},
		{"double quoted", "printf '%s' \"./" + token + "\""},
		{"unquoted", "printf '%s' ./" + token},
		{"ANSI-C quotes", "printf '%s' $'./" + token + "'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			command := engine.restoreBash(tc.command)
			if strings.Contains(command, token) {
				t.Fatal("placeholder was not restored")
			}
			// Execute only the known printf test with synthetic text.
			cmd := exec.Command(bash, "-c", command)
			cmd.Dir = t.TempDir()
			got, err := cmd.Output()
			if err != nil || string(got) != "./"+original {
				t.Fatalf("literal argument = %q, error = %v", got, err)
			}
		})
	}
}

func TestRestoreBashDoesNotRewriteHereDocument(t *testing.T) {
	const token = "__VG_PATH_02468ace1234__"
	manager := session.NewManager(time.Hour, 10)
	t.Cleanup(manager.Close)
	manager.Register(token, "O'Brien")
	engine := NewEngine(manager, "__VG_")
	cmd := "cat <<'EOF'\n" + token + "\nEOF\n"
	if got := engine.restoreBash(cmd); got != cmd {
		t.Fatalf("heredoc was rewritten: %q", got)
	}
}
