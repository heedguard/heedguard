package shellhist

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func ago(days int) time.Time { return now.AddDate(0, 0, -days) }

func write(t *testing.T, home, name, text string) {
	t.Helper()
	p := filepath.Join(home, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(home string, programs ...string) *History {
	set := map[string]bool{}
	for _, p := range programs {
		set[p] = true
	}
	return Read(home, set, now)
}

func (h *History) want(t *testing.T, program string, at time.Time) {
	t.Helper()
	if h == nil {
		t.Fatalf("%s: no history", program)
	}
	if got := h.Last([]string{program}); !got.Equal(at) {
		t.Errorf("%s: %v, want %v", program, got, at)
	}
}

func TestShells(t *testing.T) {
	for name, text := range map[string]string{
		".zsh_history": fmt.Sprintf(": %d:0;jq .\n: %d:3;for f in *; do\\\n  rg x $f\\\ndone\n: %d:0;ls\n",
			ago(10).Unix(), ago(5).Unix(), ago(300).Unix()),
		".bash_history": fmt.Sprintf("ls\n#%d\nls\n#%d\njq .\n#%d\nfor f in *; do\n  rg x $f\ndone\n",
			ago(300).Unix(), ago(10).Unix(), ago(5).Unix()),
		".local/share/fish/fish_history": fmt.Sprintf("- cmd: ls\n  when: %d\n- cmd: jq .\n  when: %d\n  paths:\n    - a\n- cmd: for f in *\\n rg x $f\\nend\n  when: %d\n",
			ago(300).Unix(), ago(10).Unix(), ago(5).Unix()),
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			write(t, home, name, text)
			h := read(home, "jq", "rg", "tmux")
			h.want(t, "jq", ago(10))
			h.want(t, "rg", ago(5))
			h.want(t, "tmux", time.Time{})
			if !h.Since.Equal(ago(300)) {
				t.Errorf("since %v", h.Since)
			}
		})
	}
}

// Without dates nothing can be concluded, nor with impossible ones.
func TestNoDates(t *testing.T) {
	for name, text := range map[string]string{
		"plain":      "jq .\nls\n",
		"future":     fmt.Sprintf(": %d:0;jq .\n", now.AddDate(1, 0, 0).Unix()),
		"too old":    ": 12:0;jq .\n",
		"not a date": ": x:0;jq .\n: 99999999999999999999:0;jq .\n",
		"binary":     "\x00\xff\xfe;;;\n: \n: ;\n",
		"empty":      "",
	} {
		home := t.TempDir()
		write(t, home, ".zsh_history", text)
		write(t, home, ".bash_history", text)
		if h := read(home, "jq"); h != nil {
			t.Errorf("%s: %+v", name, h)
		}
	}
	if h := read(t.TempDir(), "jq"); h != nil {
		t.Errorf("no files: %+v", h)
	}
}

// Only the day of what was asked for is kept.
func TestNothingElseIsKept(t *testing.T) {
	home := t.TempDir()
	write(t, home, ".zsh_history", fmt.Sprintf(": %d:0;TOKEN=hunter2 jq --key hunter2 'hunter2'\n: %d:0;hunter2 secret\n", ago(1).Unix(), ago(1).Unix()))
	h := read(home, "jq")
	h.want(t, "jq", ago(1))
	if s := fmt.Sprintf("%+v", h); strings.Contains(s, "hunter2") || len(h.last) != 1 {
		t.Errorf("kept: %s", s)
	}
}

func TestLongLinesAndFiles(t *testing.T) {
	home := t.TempDir()
	write(t, home, ".zsh_history", fmt.Sprintf(": %d:0;echo %s\n: %d:0;jq .\n", ago(3).Unix(), strings.Repeat("x", 3*maxLine), ago(2).Unix()))
	read(home, "jq").want(t, "jq", ago(2))

	// Of a file over the limit, its end.
	f, err := os.Create(filepath.Join(home, ".bash_history"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, "#%d\nrg old\n", ago(400).Unix())
	if err := f.Truncate(maxFile + 100); err != nil {
		t.Fatal(err)
	}
	f.Seek(0, 2)
	fmt.Fprintf(f, "\n#%d\ntmux\n", ago(1).Unix())
	f.Close()
	h := read(home, "rg", "tmux")
	h.want(t, "rg", time.Time{})
	h.want(t, "tmux", ago(1))
}

func TestEachProgram(t *testing.T) {
	for l, want := range map[string]string{
		"jq .":                          "jq",
		"  /opt/homebrew/bin/jq .":      "jq",
		"cat x | jq . && rg y; tmux":    "cat jq rg tmux",
		"sudo -E env A=b C='d e' jq":    "jq",
		`FOO="a b" \jq`:                 "jq",
		"brew install virtualenv":       "brew",
		`echo "a | jq" 'b; rg' c\;tmux`: "echo",
		"echo $(jq . x) `rg y`":         "echo jq rg",
		"if rg x; then tmux; fi":        "rg tmux fi",
		"find . | xargs -0 jq":          "find jq",
		"'jq' x":                        "jq",
		"":                              "",
		`"unfinished`:                   "unfinished",
		`trailing\`:                     "trailing",
		"virtualenv -p python3 .venv":   "virtualenv",
	} {
		var got []string
		eachProgram([]byte(l), func(b []byte) { got = append(got, string(b)) })
		if !slices.Equal(got, strings.Fields(want)) {
			t.Errorf("%q: %q, want %q", l, got, want)
		}
	}
}

func FuzzEachProgram(f *testing.F) {
	f.Add([]byte(`a "b\`))
	f.Fuzz(func(t *testing.T, l []byte) { eachProgram(l, func([]byte) {}) })
}
