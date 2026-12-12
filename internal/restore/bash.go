package restore

import (
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// IsBashTool identifies Bash's command schema. Other tools can have a command
// field with different semantics, including tools that accept non-shell argv.
func IsBashTool(name string) bool {
	return strings.EqualFold(name, "bash")
}

type shellLiteral struct {
	start int
	end   int
	quote byte
}

func (e *Engine) restoreBash(command string) string {
	repls := e.findReplacements([]byte(command))
	if len(repls) == 0 {
		return command
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil {
		return command
	}
	var literals []shellLiteral
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.CallExpr:
			for _, arg := range n.Args {
				literals = collectShellLiterals(literals, arg)
			}
		case *syntax.Assign:
			literals = collectShellLiterals(literals, n.Value)
		case *syntax.Redirect:
			if n.Op == syntax.Hdoc || n.Op == syntax.DashHdoc {
				return false
			}
			literals = collectShellLiterals(literals, n.Word)
		}
		return true
	})
	sort.Slice(literals, func(i, j int) bool { return literals[i].start < literals[j].start })

	var out strings.Builder
	last, i := 0, 0
	for _, repl := range repls {
		if repl.start < last || strings.IndexByte(repl.orig, 0) >= 0 {
			continue
		}
		for i < len(literals) && literals[i].end <= repl.start {
			i++
		}
		if i == len(literals) {
			break
		}
		lit := literals[i]
		if repl.start < lit.start || repl.end > lit.end {
			continue
		}
		if lit.quote != '\'' && lit.quote != '$' && escapedShellOffset(command, lit.start, repl.start) {
			continue
		}
		out.WriteString(command[last:repl.start])
		out.WriteString(escapeShellLiteral(repl.orig, lit.quote))
		last = repl.end
	}
	if last == 0 {
		return command
	}
	out.WriteString(command[last:])
	return out.String()
}

func collectShellLiterals(literals []shellLiteral, word *syntax.Word) []shellLiteral {
	if word == nil {
		return literals
	}
	for _, part := range word.Parts {
		switch n := part.(type) {
		case *syntax.Lit:
			literals = append(literals, shellLiteral{start: int(n.Pos().Offset()), end: int(n.End().Offset())})
		case *syntax.SglQuoted:
			start, quote := int(n.Left.Offset())+1, byte('\'')
			if n.Dollar {
				start++
				quote = '$'
			}
			literals = append(literals, shellLiteral{start: start, end: int(n.Right.Offset()), quote: quote})
		case *syntax.DblQuoted:
			for _, segment := range n.Parts {
				if lit, ok := segment.(*syntax.Lit); ok {
					literals = append(literals, shellLiteral{start: int(lit.Pos().Offset()), end: int(lit.End().Offset()), quote: '"'})
				}
			}
		}
	}
	return literals
}

func escapedShellOffset(command string, start, offset int) bool {
	backslashes := 0
	for i := offset - 1; i >= start && command[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 != 0
}

var (
	doubleQuoteShell = strings.NewReplacer("\\", "\\\\", "\"", "\\\"", "$", "\\$", "`", "\\`")
	ansiQuoteShell   = strings.NewReplacer("\\", "\\\\", "'", "\\'")
)

func escapeShellLiteral(value string, quote byte) string {
	switch quote {
	case '\'':
		return strings.ReplaceAll(value, "'", "'\\''")
	case '"':
		return doubleQuoteShell.Replace(value)
	case '$':
		return ansiQuoteShell.Replace(value)
	default:
		if value != "" && strings.IndexFunc(value, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./-:", r))
		}) == -1 {
			return value
		}
		return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
	}
}
