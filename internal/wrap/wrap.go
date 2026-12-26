// Package wrap fits the CLI's readable output into 80 columns without
// losing anything. Prose is wrapped at spaces, and a word longer than
// a line, such as a path, is split after a slash. A shell command is
// wrapped at its arguments with backslash continuations, so that pasting
// every line into a shell gives it exactly the same arguments; a fix
// command is never cut.
//
// Widths count runes: the CLI's text, in English and Spanish, has no wide
// characters.
package wrap

import (
	"strings"
	"unicode/utf8"
)

// Width is the column the readable output fits in.
const Width = 80

func width(s string) int { return utf8.RuneCountInString(s) }

// Text wraps prose: first goes before the first line, and the following
// lines are indented by hang spaces. It returns the lines with a newline
// after each. A text that fits is left as it is, spacing included.
func Text(first, text string, hang int) string { return wrapWords(first, text, hang, true) }

// Paste wraps text to paste into a file (a JSON block, a requirements
// line) at its spaces only: a word is never split. One longer than a line
// goes whole on a line of its own from column 0, past the edge if it must:
// what is copied is what the file needs.
func Paste(first, text string, hang int) string { return wrapWords(first, text, hang, false) }

func wrapWords(first, text string, hang int, splitLong bool) string {
	if !strings.Contains(text, "\n") && width(first+text) <= Width {
		return strings.TrimRight(first+text, " ") + "\n"
	}
	var b strings.Builder
	line, lineW := first, width(first)
	empty := true // nothing but the prefix on the line yet
	pad := strings.Repeat(" ", hang)
	flush := func() {
		b.WriteString(strings.TrimRight(line, " "))
		b.WriteByte('\n')
		line, lineW, empty = pad, hang, true
	}
	for _, w := range strings.Fields(text) {
		for w != "" {
			sep, sepW := " ", 1
			if empty {
				sep, sepW = "", 0
			}
			ww := width(w)
			if lineW+sepW+ww <= Width {
				line += sep + w
				lineW += sepW + ww
				empty = false
				break
			}
			if !empty {
				flush()
				continue
			}
			if !splitLong {
				// Whole, from column 0 so that as little as possible goes
				// past the edge: spacing does not matter in a pasted block.
				if line == pad && hang > 0 {
					line, lineW = "", 0
				}
				line += w
				lineW += ww
				empty = false
				break
			}
			// Longer than a whole line: split it, after a slash if one fits.
			head, tail := split(w, max(Width-lineW, 1))
			line += head
			lineW += width(head)
			empty = false
			w = tail
			flush()
		}
	}
	if !empty || b.Len() == 0 {
		flush()
	}
	return b.String()
}

// split cuts w so that its head takes at most n columns, after the last
// slash that fits or else at n.
func split(w string, n int) (string, string) {
	runes := []rune(w)
	if len(runes) <= n {
		return w, ""
	}
	cut := n
	for i := n; i > 0; i-- {
		if runes[i-1] == '/' {
			cut = i
			break
		}
	}
	return string(runes[:cut]), string(runes[cut:])
}

// Shell wraps a shell command: first goes before the first line, and the
// following ones, after a backslash continuation, are indented by hang
// spaces. An argument longer than a line is split inside its single quotes
// (closing them, continuing on a line that starts at column 0 and opening
// them again), which the shell joins back; one with no single-quoted part
// to split is left whole.
func Shell(first, cmd string, hang int) string {
	var b strings.Builder
	line, lineW := first, width(first)
	empty := true
	pad := strings.Repeat(" ", hang)
	next := func(indent string) {
		b.WriteString(line)
		b.WriteString(" \\\n")
		line, lineW, empty = indent, width(indent), true
	}
	for _, tok := range tokens(cmd) {
		for {
			sep, sepW := " ", 1
			if empty {
				sep, sepW = "", 0
			}
			tw := width(tok)
			// Every line but the last ends in " \".
			if lineW+sepW+tw+2 <= Width {
				line += sep + tok
				lineW += sepW + tw
				empty = false
				break
			}
			if !empty {
				next(pad)
				continue
			}
			// A word that fits a line only without its &&: the && starts
			// the next line instead of the word being split.
			if base, ok := strings.CutSuffix(tok, " &&"); ok && lineW+width(base)+2 <= Width {
				line += base
				lineW += width(base)
				empty = false
				tok = "&&"
				continue
			}
			head, tail, ok := splitQuoted(tok, Width-lineW-2) // room for the closing quote and the backslash
			if !ok {
				line += tok // cannot be split safely: left whole
				lineW += tw
				empty = false
				break
			}
			// The head ends inside single quotes: close them, continue at
			// column 0 (an indent would become a separate argument) and
			// open them again.
			b.WriteString(line + head + "'\\\n")
			line, lineW, empty = "'", 1, false
			tok = tail
			if lineW+width(tok)+2 <= Width {
				line += tok
				lineW += width(tok)
				break
			}
			// Still too long: go on splitting from column 0.
			line, lineW, empty = "", 0, true
			tok = "'" + tok
		}
	}
	b.WriteString(line)
	b.WriteByte('\n')
	return b.String()
}

// tokens splits a command at the spaces outside quotes. Runs of spaces
// count as one, as for the shell.
func tokens(cmd string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	escaped := false
	for _, r := range cmd {
		switch {
		case escaped:
			escaped = false
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\\':
			escaped = true
		case r == '\'' || r == '"':
			quote = r
		case r == ' ':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	// An && stays with the word before it, so that a line ends in it and
	// the next command starts a line.
	merged := out[:0]
	for _, t := range out {
		if t == "&&" && len(merged) > 0 {
			merged[len(merged)-1] += " &&"
			continue
		}
		merged = append(merged, t)
	}
	return merged
}

// splitQuoted cuts tok at most n columns in, at a point inside single
// quotes (after a slash there if one fits), so that the head can close the
// quotes and the tail can open them again. ok is false when no such point
// exists.
func splitQuoted(tok string, n int) (head, tail string, ok bool) {
	runes := []rune(tok)
	inside := make([]bool, len(runes)+1) // inside[i]: a cut before runes[i] falls inside single quotes
	var quote rune
	escaped := false
	for i, r := range runes {
		inside[i] = quote == '\'' && i > 0 && runes[i-1] != '\''
		switch {
		case escaped:
			escaped = false
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\\':
			escaped = true
		case r == '\'' || r == '"':
			quote = r
		}
	}
	best := -1
	for i := min(n, len(runes)-1); i > 0; i-- {
		if !inside[i] || runes[i] == '\'' {
			continue
		}
		if best < 0 {
			best = i
		}
		if runes[i-1] == '/' {
			best = i
			break
		}
	}
	if best < 0 {
		return "", "", false
	}
	return string(runes[:best]), string(runes[best:]), true
}
