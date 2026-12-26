package safeio

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	in := func(n string) string { return filepath.Join(dir, n) }
	if err := os.WriteFile(in("f"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, to := range map[string]string{"link": in("f"), "zero": "/dev/zero", "null": "/dev/null"} {
		if err := os.Symlink(to, in(link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(in("fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"f", "link"} {
		if b, err := ReadFile(in(n), 5); err != nil || string(b) != "12345" {
			t.Errorf("%s: %q, %v", n, b, err)
		}
	}
	if _, err := ReadFile(in("f"), 4); err == nil {
		t.Error("over the limit, but read")
	}
	for _, n := range []string{"zero", "null", "fifo", "."} {
		done := make(chan error, 1)
		go func() { _, err := ReadFile(in(n), 1<<20); done <- err }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegular) {
				t.Errorf("%s: %v", n, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: still reading", n)
		}
	}
}

func TestPrinter(t *testing.T) {
	for in, want := range map[string]string{
		"plain ñ → 1.0\n\tx":          "plain ñ → 1.0\n\tx",
		"a\x1b[2J\x1b]52;c;ZQ==\x07b": `a\u001b[2J\u001b]52;c;ZQ==\u0007b`,
		"a\rb\x7f\u009bc":             `a\u000db\u007f\u009bc`,
		"\u202egnp.exe\u2066\u200f":   `\u202egnp.exe\u2066\u200f`,
		"half a rune \xc3":            "half a rune \xc3",
	} {
		var b bytes.Buffer
		if n, err := (Printer{&b}).Write([]byte(in)); n != len(in) || err != nil {
			t.Errorf("%q: %d, %v", in, n, err)
		}
		if b.String() != want {
			t.Errorf("%q: %q, want %q", in, b.String(), want)
		}
	}
	// JSON keeps its meaning.
	var b bytes.Buffer
	in, out := "a\x1b\u009b\u202e\x7f\n", ""
	if err := json.NewEncoder(Printer{&b}).Encode(in); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b.Bytes(), &out); err != nil || out != in {
		t.Errorf("%s: %q, %v", b.String(), out, err)
	}
}
