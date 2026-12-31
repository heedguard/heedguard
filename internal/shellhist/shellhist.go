// Package shellhist says when a program was last run, by the history of the
// user's shells. A history can hold secrets, so nothing of it leaves this
// package but a day per program, and only for the programs asked for: not
// the arguments, not the other commands, not even in an error.
package shellhist

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strconv"
	"time"

	"github.com/heedguard/heedguard/internal/safeio"
)

const (
	// maxFile is how much of a file is read, from its end: the newest.
	maxFile = 64 << 20
	// maxLine bounds a line; the rest of a longer one is skipped.
	maxLine = 64 << 10
)

// files are where the shells keep their history unless told otherwise. The
// scheduled runs do not have the shell's environment, so HISTFILE is not
// known.
var files = []struct {
	path string
	read func(*reader, *bufio.Reader)
}{
	{".zsh_history", (*reader).zsh},
	{".zhistory", (*reader).zsh},
	{".config/zsh/.zsh_history", (*reader).zsh},
	{".bash_history", (*reader).bash},
	{".local/share/fish/fish_history", (*reader).fish},
}

// History is what was found about the programs asked for.
type History struct {
	// Since is the oldest date of any command.
	Since time.Time
	last  map[string]time.Time
}

// Last is when any of these programs was last run, zero when none appears.
func (h *History) Last(programs []string) time.Time {
	var last time.Time
	for _, p := range programs {
		if t := h.last[p]; t.After(last) {
			last = t
		}
	}
	return last
}

// Read looks for the programs in the histories under home. nil when none
// has dates (zsh writes them with EXTENDED_HISTORY and bash with
// HISTTIMEFORMAT; fish, always): without them nothing can be concluded.
func Read(home string, programs map[string]bool, now time.Time) *History {
	r := &reader{programs: programs, now: now, h: History{last: map[string]time.Time{}}}
	for _, f := range files {
		if file, err := open(filepath.Join(home, f.path)); err == nil {
			f.read(r, file.Reader)
			file.Close()
		}
	}
	if r.h.Since.IsZero() {
		return nil
	}
	return &r.h
}

type tail struct {
	*bufio.Reader
	io.Closer
}

// open reads the end of a file, from the start of a line.
func open(path string) (*tail, error) {
	f, err := safeio.Open(path)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	cut := info.Size() > maxFile
	if cut {
		if _, err := f.Seek(-maxFile, io.SeekEnd); err != nil {
			f.Close()
			return nil, err
		}
	}
	b := bufio.NewReaderSize(io.LimitReader(f, maxFile), maxLine)
	if cut {
		line(b)
	}
	return &tail{b, f}, nil
}

// line is the next line, its first maxLine bytes if it is longer. It is
// valid until the next call.
func line(b *bufio.Reader) (l []byte, ok bool) {
	l, err := b.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		l = bytes.Clone(l)
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = b.ReadSlice('\n')
		}
		return l, true
	}
	return bytes.TrimSuffix(l, []byte("\n")), err == nil || len(l) > 0
}

type reader struct {
	programs map[string]bool
	now      time.Time
	h        History
}

// zsh: ": 1700000000:0;command". A command of several lines goes on after a
// backslash.
func (r *reader) zsh(b *bufio.Reader) {
	var at time.Time
	goesOn := false
	for l, ok := line(b); ok; l, ok = line(b) {
		more := bytes.HasSuffix(l, []byte(`\`))
		if !goesOn {
			at = time.Time{}
			if rest, found := bytes.CutPrefix(l, []byte(": ")); found {
				if stamp, cmd, found := bytes.Cut(rest, []byte(";")); found {
					stamp, _, _ = bytes.Cut(stamp, []byte(":"))
					at, l = r.date(stamp), cmd
				}
			}
		}
		r.command(l, at)
		goesOn = more
	}
}

// bash: "#1700000000" and the command in the lines after it.
func (r *reader) bash(b *bufio.Reader) {
	var at time.Time
	for l, ok := line(b); ok; l, ok = line(b) {
		if stamp, found := bytes.CutPrefix(l, []byte("#")); found && len(stamp) >= 9 {
			if _, err := strconv.ParseInt(string(stamp), 10, 64); err == nil {
				at = r.date(stamp)
				continue
			}
		}
		r.command(l, at)
	}
}

// fish: "- cmd: command" and then "  when: 1700000000".
func (r *reader) fish(b *bufio.Reader) {
	var cmd []byte
	for l, ok := line(b); ok; l, ok = line(b) {
		if c, found := bytes.CutPrefix(l, []byte("- cmd: ")); found {
			cmd = append(cmd[:0], bytes.ReplaceAll(c, []byte(`\n`), []byte("\n"))...)
		} else if w, found := bytes.CutPrefix(l, []byte("  when: ")); found {
			r.command(cmd, r.date(w))
			cmd = cmd[:0]
		}
	}
}

// date is a time in seconds, zero when it is not one that can be: before
// 2000, or in the future.
func (r *reader) date(b []byte) time.Time {
	n, err := strconv.ParseInt(string(bytes.TrimSpace(b)), 10, 64)
	t := time.Unix(n, 0)
	if err != nil || n < 946684800 || t.After(r.now.Add(time.Hour)) {
		return time.Time{}
	}
	if r.h.Since.IsZero() || t.Before(r.h.Since) {
		r.h.Since = t
	}
	return t
}

// command notes the programs a command line runs, if it has a date.
func (r *reader) command(l []byte, at time.Time) {
	if at.IsZero() {
		return
	}
	eachProgram(l, func(name []byte) {
		if r.programs[string(name)] && at.After(r.h.last[string(name)]) {
			r.h.last[string(name)] = at
		}
	})
}

// before are words with a command after them.
var before = map[string]bool{"sudo": true, "command": true, "exec": true, "time": true, "nohup": true, "env": true, "noglob": true,
	"nocorrect": true, "builtin": true, "xargs": true, "watch": true, "if": true, "then": true, "else": true, "elif": true,
	"while": true, "until": true, "do": true, "!": true, "{": true}

// eachProgram gives the name of each program of a command line, without its
// folder: the first word, and the first after a pipe, a separator or an open
// parenthesis. It is not a shell's parser: a name it gets wrong is not one of
// those asked for, or counts as used.
func eachProgram(l []byte, yield func([]byte)) {
	first := true // the next word is a program
	for i := 0; i < len(l); {
		switch c := l[i]; {
		case c == ' ' || c == '\t':
			i++
			continue
		case bytes.IndexByte([]byte("|&;()`\n"), c) >= 0:
			first = true
			i++
			continue
		}
		start := i
		var quote byte
	word:
		for ; i < len(l); i++ {
			switch c := l[i]; {
			case quote != 0:
				if c == quote {
					quote = 0
				} else if c == '\\' && quote == '"' {
					i++
				}
			case c == '\'' || c == '"':
				quote = c
			case c == '\\':
				i++
			case bytes.IndexByte([]byte(" \t|&;()`\n"), c) >= 0:
				break word
			}
		}
		i = min(i, len(l))
		if !first {
			continue
		}
		w := bytes.Trim(l[start:i], `'"\`)
		if len(w) == 0 || w[0] == '-' || bytes.IndexByte(w, '=') > 0 || before[string(w)] {
			continue // an option or a variable of what goes before
		}
		first = false
		yield(w[bytes.LastIndexByte(w, '/')+1:])
	}
}
