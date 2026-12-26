package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

// How uv was installed decides how its fix updates it first.
func TestUVInstall(t *testing.T) {
	home, brew := t.TempDir(), t.TempDir()
	env := Env{Home: home, BrewPrefixes: []string{brew}}
	if got := uvInstall(env); got != "" {
		t.Errorf("nothing: %q", got)
	}
	cellar := filepath.Join(brew, "Cellar/uv/0.11.2/bin")
	os.MkdirAll(cellar, 0o700)
	os.WriteFile(filepath.Join(cellar, "uv"), nil, 0o700)
	os.MkdirAll(filepath.Join(brew, "bin"), 0o700)
	os.Symlink(filepath.Join(cellar, "uv"), filepath.Join(brew, "bin/uv"))
	if got := uvInstall(env); got != "homebrew" {
		t.Errorf("formula: %q", got)
	}
	os.MkdirAll(filepath.Join(home, ".config/uv"), 0o700)
	os.WriteFile(filepath.Join(home, ".config/uv/uv-receipt.json"), []byte("{}"), 0o600)
	if got := uvInstall(env); got != "uv-installer" {
		t.Errorf("receipt: %q", got)
	}
}
