package ifslint

import (
	"fmt"
	"strings"
	"unicode"
)

// TokenKind identifies lexical elements in a QNX mkifs .build file.
type TokenKind int

const (
	TokEOF TokenKind = iota
	TokNewline
	TokAttrBlock // [...]
	TokLBrace    // {
	TokRBrace    // }
	TokEquals    // =
	TokWord      // identifier, path, command, or flag
	TokString    // "..." or '...'
	TokComment   // #...
)

// String returns a human-readable token kind name.
func (k TokenKind) String() string {
	switch k {
	case TokEOF:
		return "EOF"
	case TokNewline:
		return "NEWLINE"
	case TokAttrBlock:
		return "ATTR_BLOCK"
	case TokLBrace:
		return "LBRACE"
	case TokRBrace:
		return "RBRACE"
	case TokEquals:
		return "EQUALS"
	case TokWord:
		return "WORD"
	case TokString:
		return "STRING"
	case TokComment:
		return "COMMENT"
	default:
		return fmt.Sprintf("TOKEN(%d)", int(k))
	}
}

// Token represents a single lexed token with 1-based line and column metadata.
type Token struct {
	Kind   TokenKind `json:"kind"`
	Value  string    `json:"value"`
	Line   int       `json:"line"`
	Column int       `json:"column"`
}

// Lex tokenizes the contents of a QNX Neutrino mkifs .build file.
func Lex(input string) ([]Token, error) {
	var tokens []Token
	runes := []rune(strings.ReplaceAll(input, "\r\n", "\n"))
	n := len(runes)
	line := 1
	col := 1
	i := 0

	advance := func() rune {
		r := runes[i]
		i++
		if r == '\n' {
			line++
			col = 1
		} else {
			col++
		}
		return r
	}

	for i < n {
		r := runes[i]

		// Handle horizontal whitespace.
		if r == ' ' || r == '\t' {
			advance()
			continue
		}

		// Handle escaped newline line continuation.
		if r == '\\' && i+1 < n && runes[i+1] == '\n' {
			advance()
			advance()
			continue
		}

		if r == '\n' {
			tokens = append(tokens, Token{Kind: TokNewline, Value: "\n", Line: line, Column: col})
			advance()
			continue
		}

		if r == '#' {
			startLine, startCol := line, col
			var sb strings.Builder
			for i < n && runes[i] != '\n' {
				sb.WriteRune(advance())
			}
			tokens = append(tokens, Token{Kind: TokComment, Value: sb.String(), Line: startLine, Column: startCol})
			continue
		}

		if r == '[' {
			startLine, startCol := line, col
			advance() // consume '['
			var sb strings.Builder
			closed := false
			for i < n {
				cur := runes[i]
				if cur == '\n' {
					break
				}
				if cur == ']' {
					advance()
					closed = true
					break
				}
				sb.WriteRune(advance())
			}
			if !closed {
				return nil, fmt.Errorf("line %d, col %d: unterminated attribute block '['", startLine, startCol)
			}
			tokens = append(tokens, Token{Kind: TokAttrBlock, Value: strings.TrimSpace(sb.String()), Line: startLine, Column: startCol})
			continue
		}

		if r == '{' {
			tokens = append(tokens, Token{Kind: TokLBrace, Value: "{", Line: line, Column: col})
			advance()
			continue
		}

		if r == '}' {
			tokens = append(tokens, Token{Kind: TokRBrace, Value: "}", Line: line, Column: col})
			advance()
			continue
		}

		if r == '=' {
			tokens = append(tokens, Token{Kind: TokEquals, Value: "=", Line: line, Column: col})
			advance()
			continue
		}

		if r == '"' || r == '\'' {
			quote := r
			startLine, startCol := line, col
			advance()
			var sb strings.Builder
			closed := false
			for i < n {
				cur := advance()
				if cur == '\\' && i < n {
					next := advance()
					sb.WriteRune(next)
					continue
				}
				if cur == quote {
					closed = true
					break
				}
				sb.WriteRune(cur)
			}
			if !closed {
				return nil, fmt.Errorf("line %d, col %d: unterminated string literal", startLine, startCol)
			}
			tokens = append(tokens, Token{Kind: TokString, Value: sb.String(), Line: startLine, Column: startCol})
			continue
		}

		// Bare word (path, flag, directive, env key, etc.)
		startLine, startCol := line, col
		var sb strings.Builder
		for i < n {
			cur := runes[i]
			if unicode.IsSpace(cur) || cur == '=' || cur == '{' || cur == '}' || cur == '[' || cur == ']' || cur == '#' {
				break
			}
			if cur == '\\' && i+1 < n && runes[i+1] == '\n' {
				break
			}
			sb.WriteRune(advance())
		}
		if sb.Len() > 0 {
			tokens = append(tokens, Token{Kind: TokWord, Value: sb.String(), Line: startLine, Column: startCol})
		}
	}

	tokens = append(tokens, Token{Kind: TokEOF, Value: "", Line: line, Column: col})
	return tokens, nil
}
