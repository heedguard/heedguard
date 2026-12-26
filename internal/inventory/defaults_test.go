package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRuntimeDefaults(t *testing.T) {
	home := t.TempDir()
	write := func(p, s string) {
		p = filepath.Join(home, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".nvm/alias/default", "v22.22.2\n")
	write(".pyenv/version", "3.12.11\nsystem\n")
	write(".tool-versions", "# mine\nnodejs 22.22.2 20 # two\ngolang ref:master\nruby 3.3.0\n")
	write(".config/mise/config.toml", "[tools]\nnode = \"22\"\npython = [\"3.12.11\", \"3.11\"]\ngo = { version = \"1.26.0\" }\nterraform = \"1\"\n")
	if err := os.MkdirAll(filepath.Join(home, ".local/share/fnm/aliases"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home+"/.local/share/fnm/node-versions/v22.22.2/installation", filepath.Join(home, ".local/share/fnm/aliases/default")); err != nil {
		t.Fatal(err)
	}
	d := RuntimeDefaults(Env{Home: home, NVMDir: filepath.Join(home, ".nvm")})
	for _, c := range []struct {
		manager, runtime, version string
		want                      int
	}{
		{"nvm", "node", "22.22.2", 1},
		{"nvm", "node", "22.22.20", 0},
		{"fnm", "node", "22.22.2", 1},
		{"pyenv", "python", "3.12.11", 1},
		{"pyenv", "python", "3.12.1", 0},
		{"asdf", "node", "20.1.0", 1},
		{"asdf", "go", "1.26.0", 0},
		{"mise", "node", "22.22.2", 2}, // its own file and .tool-versions
		{"mise", "python", "3.11.4", 1},
		{"mise", "go", "1.26.0", 1},
		{"volta", "node", "22.22.2", 0},
	} {
		if got := PinsOfDefault(d, c.manager, c.runtime, c.version); len(got) != c.want {
			t.Errorf("%s %s %s: %+v, want %d", c.manager, c.runtime, c.version, got, c.want)
		}
	}
	// An alias moves by itself, and hostile text is not a version.
	for _, s := range []string{"lts/*", "node", "22; rm -rf ~", ""} {
		write(".nvm/alias/default", s)
		if got := RuntimeDefaults(Env{NVMDir: filepath.Join(home, ".nvm")}); len(got) != 0 {
			t.Errorf("%q: %+v", s, got)
		}
	}
	if len(RuntimeDefaults(Env{})) != 0 {
		t.Error("no home")
	}
}
