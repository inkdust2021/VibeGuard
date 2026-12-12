package stream

import (
	"strings"

	"github.com/inkdust2021/vibeguard/internal/restore"
)

const maxBashArgumentBytes = 10 * 1024 * 1024

type toolArgumentRestorer struct {
	text  *textStreamRestorer
	name  string
	begun bool
	bash  bool

	buffer      []byte
	depth       int
	inString    bool
	escaped     bool
	passthrough bool
}

func newToolArgumentRestorer(engine *restore.Engine) *toolArgumentRestorer {
	state := newTextStreamRestorer(engine)
	state.restore = engine.RestoreJSONString
	return &toolArgumentRestorer{text: state}
}

func (r *toolArgumentRestorer) addName(name string) {
	if name != "" && name != r.name && !r.begun {
		r.name += name
	}
}

func (r *toolArgumentRestorer) Feed(fragment string) string {
	if r.passthrough || fragment == "" {
		return fragment
	}
	if !r.begun {
		trimmed := strings.TrimSpace(fragment)
		if trimmed == "" {
			return fragment
		}
		r.begun = true
		r.bash = restore.IsBashTool(r.name)
		if r.bash && trimmed[0] != '{' {
			// A Bash command requires a JSON object with a command field.
			r.passthrough = true
			return fragment
		}
	}
	if !r.bash {
		return r.text.Feed(fragment)
	}

	// A command needs the complete arguments object before its shell quoting
	// can be determined. Clients execute it only after the tool call completes.
	if len(fragment) > maxBashArgumentBytes-len(r.buffer) {
		out := string(r.buffer) + fragment
		r.buffer = nil
		r.passthrough = true
		return out
	}
	r.buffer = append(r.buffer, fragment...)
	if !r.bashObjectComplete(fragment) {
		return ""
	}

	out := r.text.eng.RestoreToolArguments(string(r.buffer), r.name)
	r.buffer = nil
	r.passthrough = true
	return out
}

func (r *toolArgumentRestorer) bashObjectComplete(fragment string) bool {
	for i := 0; i < len(fragment); i++ {
		b := fragment[i]
		if r.inString {
			switch {
			case r.escaped:
				r.escaped = false
			case b == '\\':
				r.escaped = true
			case b == '"':
				r.inString = false
			}
			continue
		}
		switch b {
		case '"':
			r.inString = true
		case '{', '[':
			r.depth++
		case '}', ']':
			r.depth--
		}
	}
	return !r.inString && r.depth == 0
}

func (r *toolArgumentRestorer) Flush() string {
	if !r.bash {
		return r.text.Flush()
	}
	out := string(r.buffer)
	r.buffer = nil
	return out
}
