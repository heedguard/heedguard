package sshconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAliases(t *testing.T) {
	home := t.TempDir()
	old := Home
	t.Cleanup(func() { Home = old })
	Home = func() (string, error) { return home, nil }
	if got := Aliases(); len(got) != 0 {
		t.Errorf("without a configuration: %q", got)
	}
	for name, text := range map[string]string{
		"config": "# Host commented\nInclude conf.d/* ~/.ssh/more \"%d/.ssh/token\"\nInclude config\n" +
			"Host web-01 web-02 # Host trailing\n  HostName 10.0.0.1\n" +
			"host=db-01\n\tHOST \"quoted\" *.example.org !web-03 web-0? -oProxyCommand=x ana@web\nMatch host other\n" +
			"Host web-01\nHostName nothost\nHost\n",
		"conf.d/a": "Host alpha\nInclude conf.d/b\n",
		"conf.d/b": "Host beta\n",
		"more":     "Host gamma\n",
		"token":    "Host hidden\n",
	} {
		p := filepath.Join(home, ".ssh", name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := strings.Join(Aliases(), " "), "alpha beta db-01 gamma quoted web-01 web-02"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
