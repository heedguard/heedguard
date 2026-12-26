package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	cases := []struct {
		args     []string
		code     int
		inStdout string
		inStderr string
	}{
		{[]string{"version"}, ExitOK, "heedguard dev", ""},
		{[]string{"--help"}, ExitOK, "usage:", ""},
		{nil, ExitError, "", "usage:"},
		{[]string{"nope"}, ExitError, "", `unknown command "nope"`},
		{[]string{"update", "--ecosystems", "npm,Maven"}, ExitError, "", `unknown ecosystem "Maven"`},
	}
	for _, c := range cases {
		var out, errOut bytes.Buffer
		if got := Run(c.args, &out, &errOut); got != c.code {
			t.Errorf("Run(%q) = %d, want %d", c.args, got, c.code)
		}
		if !strings.Contains(out.String(), c.inStdout) || !strings.Contains(errOut.String(), c.inStderr) {
			t.Errorf("Run(%q): stdout %q, stderr %q", c.args, out.String(), errOut.String())
		}
	}
}

// What a command prints cannot drive the terminal, whatever it names.
func TestOutputHasNoEscapes(t *testing.T) {
	var out, errb bytes.Buffer
	Run([]string{"inventory", "/nowhere/\x1b]52;c;ZQ==\x07"}, &out, &errb)
	if s := out.String() + errb.String(); strings.ContainsAny(s, "\x1b\x07") || !strings.Contains(s, `\u001b]52`) {
		t.Errorf("%q", s)
	}
}
