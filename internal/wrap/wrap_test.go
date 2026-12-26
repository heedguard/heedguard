package wrap

import (
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

var andAnd = regexp.MustCompile(`(^|\s)&&(\s|$)`)

func lines(s string) []string { return strings.Split(strings.TrimSuffix(s, "\n"), "\n") }

func fits(t *testing.T, s string) {
	t.Helper()
	for _, l := range lines(s) {
		if width(l) > Width {
			t.Errorf("%d columns: %q", width(l), l)
		}
	}
}

func TestText(t *testing.T) {
	long := "/Users/someone/Developer/a-very-long-organisation-name/some-repository-with-a-long-name/packages/frontend/package-lock.json"
	cases := []struct{ first, text string }{
		{"", "short"},
		{"  ", "Datos caducados: lo que sigue es lo último que se supo. Ejecuta: heedguard update && heedguard scan"},
		{"repo ", long},
		{"2026-12-11 10:00  ", "scan of 101,092 packages on 1 machine in 5.3s (+12 ~3 −1) · advisories updated: 300 records changed · 312 new advisories · 309 not installed · 3 versions not affected · 0 affect you"},
		{"", strings.Repeat("x", 200)},
	}
	for _, c := range cases {
		got := Text(c.first, c.text, 4)
		fits(t, got)
		// Nothing is lost: joining the lines gives the words back.
		var words []string
		for i, l := range lines(got) {
			if i == 0 {
				l = strings.TrimPrefix(l, c.first)
			}
			words = append(words, strings.TrimSpace(l))
		}
		if j := strings.Join(words, " "); strings.ReplaceAll(j, " ", "") != strings.ReplaceAll(c.text, " ", "") {
			t.Errorf("lost text:\n%s\nfrom %q", got, c.text)
		}
	}
	if got := Text("repo ", long, 4); !strings.HasSuffix(lines(got)[0], "/") {
		t.Errorf("a path is split after a slash:\n%s", got)
	}
	if Text("", "", 2) != "\n" {
		t.Error("empty text")
	}
}

// args runs the wrapped command through sh with every word printed instead
// of run, so the test compares what the shell would receive.
func args(t *testing.T, cmd string) string {
	t.Helper()
	// The && between commands is quoted, so that it is printed as a word
	// instead of running what follows.
	cmd = andAnd.ReplaceAllString(cmd, "$1'&&'$2")
	script := "a() { for x in \"$@\"; do printf '[%s]\\n' \"$x\"; done; }\na " + cmd
	out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("sh: %v\n%s\n%s", err, script, out)
	}
	return string(out)
}

func TestShell(t *testing.T) {
	deep := "/Users/someone/Developer/" + strings.Repeat("nested-folder/", 12) + "app"
	cmds := []string{
		"npm install 'lodash@4.17.21'",
		"cd -- '/Users/someone/Developer/app' && npm install 'lodash@4.17.21' 'minimist@1.2.8' 'semver@7.5.4' 'tar@6.2.1' 'ws@8.17.1' '@babel/traverse@7.23.2'",
		"cd -- '" + deep + "' && pnpm update 'a@1.0.0'",
		"cd -- '" + deep + deep + deep + "' && yarn up 'b@2.0.0'",
		"cd -- '/tmp/it'\\''s here' && npm install 'x@1.0.0' 'y@2.0.0' 'z@3.0.0' 'w@4.0.0' 'v@5.0.0' 'u@6.0.0' 't@7.0.0'",
		"brew upgrade 'openssl@3'",
	}
	for _, cmd := range cmds {
		for _, first := range []string{"", "  fix: ", "          arreglo: "} {
			got := Shell(first, cmd, 6)
			fits(t, got)
			if want, have := args(t, cmd), args(t, strings.TrimPrefix(got, first)); have != want {
				t.Errorf("the shell gets other arguments:\n%s\nwant\n%s\nhave\n%s", got, want, have)
			}
		}
	}
	if got := Shell("", "npm install 'a@1'", 4); got != "npm install 'a@1'\n" {
		t.Errorf("a short command is left on one line: %q", got)
	}
}

func TestPaste(t *testing.T) {
	name := strings.Repeat("n", 90)
	got := Paste("          fix: ", `"resolutions": { "`+name+`": "1.2.3" }`, 12)
	want := "          fix: \"resolutions\": {\n\"" + name + "\":\n            \"1.2.3\" }\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := Paste("  ", "x=="+name, 4); got != "  x=="+name+"\n" {
		t.Errorf("a requirements line is never split: %q", got)
	}
}

func TestShellBreaksAfterAnd(t *testing.T) {
	cmd := "cd -- '/Users/someone/Developer/a-repository-with-a-long-name' && npm install 'lodash@4.17.21' && cd -- '/tmp/b' && npm update 'minimist'"
	for _, l := range lines(Shell("  fix: ", cmd, 6)) {
		if strings.HasPrefix(strings.TrimSpace(l), "&&") {
			t.Errorf("a line starts with &&: %q", l)
		}
	}
}
