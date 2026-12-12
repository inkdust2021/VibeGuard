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

	var words []*syntax.Word
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			words = append(words, n.Args...)
		case *syntax.Assign:
			if n.Value != nil {
				words = append(words, n.Value)
			}
		case *syntax.Redirect:
			if n.Op == syntax.Hdoc || n.Op == syntax.DashHdoc {
				return false
			}
			words = append(words, n.Word)
		}
		return true
	})
	sort.Slice(words, func(i, j int) bool { return words[i].Pos().Offset() < words[j].Pos().Offset() })

	var matches []redact.Match
	var out strings.Builder
	last := 0
	for _, word := range words {
		start, end := int(word.Pos().Offset()), int(word.End().Offset())
		if start < last || !staticShellWord(word) {
			continue
		}
		fields, err := expand.Fields(nil, word)
		if err != nil || len(fields) != 1 || strings.Contains(command[start:end], fields[0]) {
			continue // Ordinary contiguous values are handled by the raw rules below.
		}
		next, ms := redactEng.RedactWithMatches([]byte(fields[0]))
		if len(ms) == 0 {
			continue
		}
		quoted, err := syntax.Quote(string(next), syntax.LangBash)
		if err != nil {
			continue
		}
		out.WriteString(command[last:start])
		out.WriteString(quoted)
		last = end
		matches = append(matches, ms...)
	}
	if len(matches) == 0 {
		return redactEng.RedactWithMatches([]byte(command))
	}
	out.WriteString(command[last:])
	result, rawMatches := redactEng.RedactWithMatches([]byte(out.String()))
	return result, append(matches, rawMatches...)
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
