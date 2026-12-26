// Package safeio has the two edges where data from outside meets the
// system: opening a file whose path or folder a repo controls,
// and writing its names to a terminal.
package safeio

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// ErrNotRegular is a path that is not a regular file, or a link to one.
var ErrNotRegular = errors.New("not a regular file")

// Open opens a regular file for reading. A repo can hold a link to
// /dev/zero, which never ends, or name one in a manifest; a FIFO or a
// terminal would block the open or the read, so it does not wait.
func Open(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = &os.PathError{Op: "open", Path: path, Err: ErrNotRegular}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// ReadFile reads a regular file of at most limit bytes.
func ReadFile(path string, limit int64) ([]byte, error) {
	f, err := Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: file too big", path)
	}
	return b, nil
}

// Printer writes to a terminal without letting the text drive it: control
// and bidirectional characters, but for the line break and the tab, come
// out as \u001b. An escape sequence in a folder's name or in a server's
// answer could otherwise hide findings or write the clipboard. In JSON, the
// same characters can only be inside a string, where \u001b means the same.
type Printer struct{ W io.Writer }

func (p Printer) Write(b []byte) (int, error) {
	if _, err := io.WriteString(p.W, Printable(string(b))); err != nil {
		return 0, err
	}
	return len(b), nil
}

// Printable is s with its control and bidirectional characters escaped.
func Printable(s string) string {
	bad := func(r rune) bool {
		return r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r))
	}
	if strings.IndexFunc(s, bad) < 0 {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if bad(r) {
			fmt.Fprintf(&b, `\u%04x`, r)
		} else {
			b.WriteString(s[i : i+n]) // an invalid byte stays as it is
		}
		i += n
	}
	return b.String()
}
