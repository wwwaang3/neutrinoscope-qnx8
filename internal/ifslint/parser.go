package ifslint

import (
	"fmt"
	"strings"
)

// Attribute represents a parsed key=value or flag entry inside `[...]`.
type Attribute struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// EntryKind classifies parsed AST statements in an mkifs .build file.
type EntryKind string

const (
	EntryAttributesOnly EntryKind = "attributes"
	EntryFile           EntryKind = "file"
	EntryInlineFile     EntryKind = "inline_file"
	EntryLink           EntryKind = "link"
	EntryScriptCommand  EntryKind = "script_command"
	EntryEnvVar         EntryKind = "env_var"
)

// Entry represents a single logical statement inside a .build section.
type Entry struct {
	Kind       EntryKind   `json:"kind"`
	Section    string      `json:"section"`
	Attributes []Attribute `json:"attributes,omitempty"`
	Dest       string      `json:"dest,omitempty"`
	Source     string      `json:"source,omitempty"`
	Command    string      `json:"command,omitempty"`
	Args       []string    `json:"args,omitempty"`
	InlineBody []string    `json:"inline_body,omitempty"`
	Line       int         `json:"line"`
	Column     int         `json:"column"`
}

// Section represents either the top-level image header/payload or an inline block like `[+script]`.
type Section struct {
	Name       string      `json:"name"`
	Attributes []Attribute `json:"attributes,omitempty"`
	Entries    []Entry     `json:"entries"`
	StartLine  int         `json:"start_line"`
}

// BuildFile is the top-level AST produced by parsing a QNX 8.0 mkifs .build file.
type BuildFile struct {
	Path       string      `json:"path"`
	GlobalAttr []Attribute `json:"global_attributes"`
	Sections   []Section   `json:"sections"`
}

// Parse converts raw .build content into a structured BuildFile AST.
func Parse(path, content string) (*BuildFile, error) {
	tokens, err := Lex(content)
	if err != nil {
		return nil, err
	}

	bf := &BuildFile{
		Path: path,
		Sections: []Section{
			{Name: "image", StartLine: 1},
		},
	}

	curSectionIdx := 0
	var pendingAttrs []Attribute

	i := 0
	n := len(tokens)

	parseAttrText := func(raw string, line, col int) []Attribute {
		var attrs []Attribute
		fields := splitAttrs(raw)
		for _, f := range fields {
			if f == "" {
				continue
			}
			if eq := strings.IndexByte(f, '='); eq >= 0 {
				attrs = append(attrs, Attribute{
					Key:    strings.TrimSpace(f[:eq]),
					Value:  strings.TrimSpace(f[eq+1:]),
					Line:   line,
					Column: col,
				})
			} else {
				attrs = append(attrs, Attribute{
					Key:    f,
					Value:  "true",
					Line:   line,
					Column: col,
				})
			}
		}
		return attrs
	}

	for i < n {
		tok := tokens[i]
		if tok.Kind == TokEOF {
			break
		}
		if tok.Kind == TokNewline || tok.Kind == TokComment {
			i++
			continue
		}

		// Accumulate attribute blocks `[...]` on the current logical line.
		if tok.Kind == TokAttrBlock {
			attrs := parseAttrText(tok.Value, tok.Line, tok.Column)
			pendingAttrs = append(pendingAttrs, attrs...)
			i++

			// Check if attribute block sits alone on a line (global/persistent attrs or section start).
			for i < n && tokens[i].Kind == TokComment {
				i++
			}
			if i < n && (tokens[i].Kind == TokNewline || tokens[i].Kind == TokEOF) {
				bf.GlobalAttr = append(bf.GlobalAttr, attrs...)
				bf.Sections[curSectionIdx].Entries = append(bf.Sections[curSectionIdx].Entries, Entry{
					Kind:       EntryAttributesOnly,
					Section:    bf.Sections[curSectionIdx].Name,
					Attributes: append([]Attribute(nil), pendingAttrs...),
					Line:       tok.Line,
					Column:     tok.Column,
				})
				pendingAttrs = nil
				if i < n && tokens[i].Kind == TokNewline {
					i++
				}
				continue
			}

			// Handle `[+script] ... = {` or `[virtual=...] .bootstrap = {` section blocks!
			if hasAttrKey(attrs, "+script") || hasAttrKey(attrs, "virtual") {
				look := i
				var targetName string
				isBraceSection := false
				for look < n && tokens[look].Kind != TokNewline && tokens[look].Kind != TokEOF {
					if tokens[look].Kind == TokWord {
						targetName = tokens[look].Value
					}
					if tokens[look].Kind == TokLBrace {
						isBraceSection = true
						break
					}
					look++
				}
				if isBraceSection && (hasAttrKey(attrs, "+script") || targetName == ".bootstrap") {
					secName := "+script"
					if targetName == ".bootstrap" {
						secName = ".bootstrap"
					}
					i = look + 1 // consume '{'
					sec := Section{
						Name:       secName,
						Attributes: append([]Attribute(nil), pendingAttrs...),
						StartLine:  tok.Line,
					}
					if targetName != "" {
						sec.Attributes = append(sec.Attributes, Attribute{
							Key:    "target",
							Value:  targetName,
							Line:   tok.Line,
							Column: tok.Column,
						})
					}
					if hasAttrKey(attrs, "virtual") {
						bf.GlobalAttr = append(bf.GlobalAttr, attrs...)
					}
					pendingAttrs = nil
					entries, nextIdx, parseErr := parseScriptBlock(tokens, i, secName)
					if parseErr != nil {
						return nil, parseErr
					}
					sec.Entries = entries
					bf.Sections = append(bf.Sections, sec)
					i = nextIdx
					continue
				}
			}
			continue
		}

		// Collect tokens until end of logical line (handling inline `{ ... }` file content).
		lineStartTok := tok
		var lineToks []Token
		for i < n && tokens[i].Kind != TokNewline && tokens[i].Kind != TokEOF {
			if tokens[i].Kind == TokComment {
				i++
				continue
			}
			lineToks = append(lineToks, tokens[i])
			i++
		}
		if i < n && tokens[i].Kind == TokNewline {
			i++
		}

		if len(lineToks) == 0 {
			pendingAttrs = nil
			continue
		}

		entry, nextIdx, parseErr := buildEntryFromLine(bf.Sections[curSectionIdx].Name, pendingAttrs, lineStartTok, lineToks, tokens, i)
		if parseErr != nil {
			return nil, parseErr
		}
		bf.Sections[curSectionIdx].Entries = append(bf.Sections[curSectionIdx].Entries, entry)
		pendingAttrs = nil
		i = nextIdx
	}

	return bf, nil
}

func parseScriptBlock(tokens []Token, start int, secName string) ([]Entry, int, error) {
	var entries []Entry
	i := start
	n := len(tokens)
	var lineAttrs []Attribute

	for i < n {
		tok := tokens[i]
		if tok.Kind == TokEOF {
			return nil, i, fmt.Errorf("line %d: unterminated [+script] block missing '}'", tok.Line)
		}
		if tok.Kind == TokRBrace {
			return entries, i + 1, nil
		}
		if tok.Kind == TokNewline || tok.Kind == TokComment {
			i++
			continue
		}
		if tok.Kind == TokAttrBlock {
			for _, f := range splitAttrs(tok.Value) {
				if eq := strings.IndexByte(f, '='); eq >= 0 {
					lineAttrs = append(lineAttrs, Attribute{Key: f[:eq], Value: f[eq+1:], Line: tok.Line, Column: tok.Column})
				} else if f != "" {
					lineAttrs = append(lineAttrs, Attribute{Key: f, Value: "true", Line: tok.Line, Column: tok.Column})
				}
			}
			i++
			continue
		}

		// Gather tokens on this script line until newline or '}'
		first := tok
		var lineToks []Token
		for i < n && tokens[i].Kind != TokNewline && tokens[i].Kind != TokRBrace && tokens[i].Kind != TokEOF {
			if tokens[i].Kind != TokComment {
				lineToks = append(lineToks, tokens[i])
			}
			i++
		}
		if i < n && tokens[i].Kind == TokNewline {
			i++
		}

		if len(lineToks) == 0 {
			lineAttrs = nil
			continue
		}

		// Check for ENV=VALUE assignment (e.g. PATH=/proc/boot)
		if len(lineToks) >= 3 && lineToks[1].Kind == TokEquals {
			var vals []string
			for _, t := range lineToks[2:] {
				vals = append(vals, t.Value)
			}
			entries = append(entries, Entry{
				Kind:       EntryEnvVar,
				Section:    secName,
				Attributes: append([]Attribute(nil), lineAttrs...),
				Dest:       lineToks[0].Value,
				Source:     strings.Join(vals, " "),
				Line:       first.Line,
				Column:     first.Column,
			})
			lineAttrs = nil
			continue
		}

		var args []string
		for _, t := range lineToks[1:] {
			args = append(args, t.Value)
		}
		entries = append(entries, Entry{
			Kind:       EntryScriptCommand,
			Section:    secName,
			Attributes: append([]Attribute(nil), lineAttrs...),
			Command:    lineToks[0].Value,
			Args:       args,
			Line:       first.Line,
			Column:     first.Column,
		})
		lineAttrs = nil
	}
	return nil, i, fmt.Errorf("unterminated [+script] block")
}

func buildEntryFromLine(secName string, attrs []Attribute, first Token, lineToks []Token, tokens []Token, nextIdx int) (Entry, int, error) {
	entry := Entry{
		Section:    secName,
		Attributes: append([]Attribute(nil), attrs...),
		Line:       first.Line,
		Column:     first.Column,
	}

	isLink := false
	for _, a := range attrs {
		if a.Key == "type" && a.Value == "link" {
			isLink = true
			break
		}
	}

	// Check if inline block `{ ... }` opens on this line
	hasOpenBrace := false
	bracePos := -1
	for idx, t := range lineToks {
		if t.Kind == TokLBrace {
			hasOpenBrace = true
			bracePos = idx
			break
		}
	}

	if hasOpenBrace {
		entry.Kind = EntryInlineFile
		if bracePos > 0 {
			entry.Dest = lineToks[0].Value
		}
		// Check if matching '}' is on the same line or later tokens
		closedOnLine := false
		var body []string
		var curLine strings.Builder
		for _, t := range lineToks[bracePos+1:] {
			if t.Kind == TokRBrace {
				closedOnLine = true
				break
			}
			if curLine.Len() > 0 {
				curLine.WriteByte(' ')
			}
			curLine.WriteString(t.Value)
		}
		if curLine.Len() > 0 {
			body = append(body, curLine.String())
		}

		i := nextIdx
		if !closedOnLine {
			curLine.Reset()
			closed := false
			for i < len(tokens) && tokens[i].Kind != TokEOF {
				t := tokens[i]
				if t.Kind == TokRBrace {
					if curLine.Len() > 0 {
						body = append(body, curLine.String())
					}
					i++
					closed = true
					break
				}
				if t.Kind == TokNewline {
					if curLine.Len() > 0 {
						body = append(body, curLine.String())
						curLine.Reset()
					}
					i++
					continue
				}
				if curLine.Len() > 0 {
					curLine.WriteByte(' ')
				}
				curLine.WriteString(t.Value)
				i++
			}
			if !closed {
				return entry, i, fmt.Errorf("line %d: unterminated inline file block '{'", first.Line)
			}
		}
		entry.InlineBody = body
		return entry, i, nil
	}

	// Check `dest = src`
	if len(lineToks) >= 3 && lineToks[1].Kind == TokEquals {
		if isLink {
			entry.Kind = EntryLink
		} else {
			entry.Kind = EntryFile
		}
		entry.Dest = lineToks[0].Value
		var srcs []string
		for _, t := range lineToks[2:] {
			srcs = append(srcs, t.Value)
		}
		entry.Source = strings.Join(srcs, " ")
		return entry, nextIdx, nil
	}

	// Single token path (e.g. `libc.so`, `devc-ser8250`, `/proc/boot/app`)
	if isLink {
		entry.Kind = EntryLink
	} else {
		entry.Kind = EntryFile
	}
	entry.Dest = lineToks[0].Value
	if len(lineToks) > 1 {
		var rest []string
		for _, t := range lineToks[1:] {
			rest = append(rest, t.Value)
		}
		entry.Source = strings.Join(rest, " ")
	} else {
		entry.Source = lineToks[0].Value
	}
	return entry, nextIdx, nil
}

func splitAttrs(raw string) []string {
	var out []string
	var cur strings.Builder
	inQuote := rune(0)
	for _, r := range raw {
		switch {
		case inQuote != 0:
			if r == inQuote {
				inQuote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			inQuote = r
		case r == ',' || r == ' ' || r == '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func hasAttrKey(attrs []Attribute, key string) bool {
	for _, a := range attrs {
		if a.Key == key {
			return true
		}
	}
	return false
}
