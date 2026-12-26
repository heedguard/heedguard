package depscope

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

var fuzzNames = []string{"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "poetry.lock", "uv.lock", "pdm.lock",
	"Pipfile.lock", "go.mod", "Cargo.lock", "Gemfile.lock", "requirements.txt"}

// manifests are the files read next to each lockfile.
var fuzzManifests = map[string]string{"package-lock.json": "package.json", "yarn.lock": "package.json", "poetry.lock": "pyproject.toml",
	"pdm.lock": "pyproject.toml", "Pipfile.lock": "Pipfile", "Cargo.lock": "Cargo.toml", "Gemfile.lock": "Gemfile"}

// FuzzClassify feeds hostile lockfiles and manifests to every parser: an
// error is fine, a panic is not, though Classify contains it.
func FuzzClassify(f *testing.F) {
	for i := range fuzzNames {
		f.Add(i, []byte(""), []byte(""))
	}
	f.Add(2, []byte("a@1:\n  version \"1.0.0\"\n:\n"), []byte(`{"dependencies":{"a":"1"}}`))
	f.Add(0, []byte(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"1"}},"node_modules/a":{"version":"1.0.0"}}}`), []byte(`{}`))
	f.Add(0, []byte(`{"dependencies":{"a":{"version":"1.0.0","requires":{"b":"1"}}}}`), []byte(`{"dependencies":{"a":"1"}}`))
	f.Add(1, []byte("lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1\n        version: 1.0.0\nsnapshots:\n  a@1.0.0: {}\n"), []byte(""))
	f.Add(3, []byte(`{"lockfileVersion":1,"workspaces":{"":{"dependencies":{"a":"1"}}},"packages":{"a":["a@1.0.0","",{"dependencies":{"b":"1"}}],"a/b":["b@1.0.0"]}}`), []byte(""))
	f.Add(4, []byte("[[package]]\nname = \"a\"\nversion = \"1.0\"\n[package.dependencies]\nb = \">=1\"\n"), []byte("[tool.poetry.dependencies]\na = \"*\"\n"))
	f.Add(5, []byte("version = 1\n[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = { virtual = \".\" }\ndependencies = [{ name = \"b\" }]\n"), []byte(""))
	f.Add(6, []byte("[[package]]\nname = \"a\"\nversion = \"1.0\"\ndependencies = [\"b>=1\"]\n"), []byte("[project]\ndependencies = [\"a\"]\n"))
	f.Add(7, []byte(`{"default":{"a":{"version":"==1.0"}},"develop":{}}`), []byte("[packages]\na = \"*\"\n"))
	f.Add(8, []byte("module x\nrequire example.com/a v1.0.0\n"), []byte(""))
	f.Add(9, []byte("[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\"b\"]\n"), []byte("[dependencies]\nb = \"1\"\n"))
	f.Add(10, []byte("GEM\n  specs:\n    a (1.0)\n      b (>= 1)\n\nDEPENDENCIES\n  a\n"), []byte("gem 'a', group: :test\n"))
	f.Fuzz(func(t *testing.T, which int, lock, manifest []byte) {
		if which < 0 {
			which = -(which + 1)
		}
		name := fuzzNames[which%len(fuzzNames)]
		dir := t.TempDir()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, lock, 0o600); err != nil {
			t.Fatal(err)
		}
		if m := fuzzManifests[name]; m != "" {
			if err := os.WriteFile(filepath.Join(dir, m), manifest, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Classify(p); errors.Is(err, errParser) {
			t.Fatal(err)
		}
	})
}
