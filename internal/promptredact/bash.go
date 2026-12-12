package promptredact

import (
	"sort"
	"strings"

	"github.com/inkdust2021/vibeguard/internal/redact"
	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// Redact values that shell quoting split across source fragments, such as a
// filename containing an apostrophe in a single-quoted command argument.
func redactBashCommand(redactEng redact.Redactor, command string) ([]byte, []redact.Match) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return redactEng.RedactWithMatches([]byte(command))
	}

	var literals []bashLiteral
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			for _, word := range n.Args {
				literals = collectBashLiterals(literals, word)
			}
		case *syntax.Assign:
			literals = collectBashLiterals(literals, n.Value)
		case *syntax.Redirect:
			if n.Op == syntax.Hdoc || n.Op == syntax.DashHdoc {
				return false
			}
			literals = collectBashLiterals(literals, n.Word)
		}
		return true
	})
	sort.Slice(literals, func(i, j int) bool { return literals[i].start < literals[j].start })

	var matches []redact.Match
	var out strings.Builder
	last := 0
	for _, literal := range literals {
		if literal.start < last {
			continue
		}
		fields, err := expand.Fields(nil, literal.word)
		if err != nil || len(fields) != 1 {
			continue
		}
		raw := command[literal.start:literal.end]
		// If the word contains escapes, a raw match can leave an escape
		// in front of the placeholder (for example a leading escaped quote).
		if !strings.Contains(raw, "\\") && strings.Contains(raw, fields[0]) {
			continue
		}
		next, ms := redactEng.RedactWithMatches([]byte(fields[0]))
		if len(ms) == 0 {
			continue
		}
		quoted, err := syntax.Quote(string(next), syntax.LangBash)
		if err != nil {
			continue
		}
		out.WriteString(command[last:literal.start])
		if literal.doubleQuoted {
			// Leave and reenter the surrounding quotes so adjacent expansions
			// keep their original quoting.
			out.WriteByte('"')
			out.WriteString(quoted)
			out.WriteByte('"')
		} else {
			out.WriteString(quoted)
		}
		last = literal.end
		matches = append(matches, ms...)
	}
	if len(matches) == 0 {
		return redactEng.RedactWithMatches([]byte(command))
	}
	out.WriteString(command[last:])
	result, rawMatches := redactEng.RedactWithMatches([]byte(out.String()))
	return result, append(matches, rawMatches...)
}

type bashLiteral struct {
	word         *syntax.Word
	start, end   int
	doubleQuoted bool
}

func collectBashLiterals(literals []bashLiteral, word *syntax.Word) []bashLiteral {
	if word == nil {
		return literals
	}
	if staticShellWord(word) {
		return append(literals, bashLiteral{word: word, start: int(word.Pos().Offset()), end: int(word.End().Offset())})
	}

	// Decode literal sections of double-quoted arguments without evaluating
	// the expansions next to them (for example "$HOME/file").
	for _, part := range word.Parts {
		quoted, ok := part.(*syntax.DblQuoted)
		if !ok || quoted.Dollar {
			continue
		}
		for _, segment := range quoted.Parts {
			lit, ok := segment.(*syntax.Lit)
			if !ok || !strings.Contains(lit.Value, "\\") {
				continue
			}
			static := &syntax.Word{Parts: []syntax.WordPart{
				&syntax.DblQuoted{Parts: []syntax.WordPart{lit}},
			}}
			literals = append(literals, bashLiteral{
				word: static, start: int(lit.Pos().Offset()), end: int(lit.End().Offset()), doubleQuoted: true,
			})
		}
	}
	return literals
}

// Only evaluate literal quoting. Expansions, substitutions and glob patterns
// keep their original syntax and are handled by the ordinary redaction rules.
func staticShellWord(word *syntax.Word) bool {
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[]{}~") {
				return false
			}
		case *syntax.SglQuoted:
		case *syntax.DblQuoted:
			if p.Dollar {
				return false
			}
			for _, segment := range p.Parts {
				if _, ok := segment.(*syntax.Lit); !ok {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}
