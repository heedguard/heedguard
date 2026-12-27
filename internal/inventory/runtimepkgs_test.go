package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/heedguard/heedguard/internal/contract"
)

// As nvm, fnm, mise, asdf, pyenv and pip leave them.
func TestRuntimePackages(t *testing.T) {
	put := func(root string, files ...string) string {
		for _, f := range files {
			p := filepath.Join(root, f)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(`{"version":"1.6.0"}`), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	site := "lib/python3.12/site-packages/"
	linked := put(t.TempDir(), "lib/node_modules/npm/package.json")
	if err := os.Symlink("/code/mine", filepath.Join(linked, "lib/node_modules/mine")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, runtime, root string
		want                []string
	}{
		{"node as installed", "node", put(t.TempDir(), "lib/node_modules/npm/package.json", "lib/node_modules/corepack/package.json", "lib/node_modules/.package-lock.json"), nil},
		{"node", "node", put(t.TempDir(), "lib/node_modules/npm/package.json", "lib/node_modules/cowsay/package.json", "lib/node_modules/@a/b/package.json"), []string{"@a/b 1.6.0", "cowsay 1.6.0"}},
		{"node, linked", "node", linked, []string{"mine "}},
		{"fnm", "node", put(t.TempDir(), "installation/lib/node_modules/cowsay/package.json"), []string{"cowsay 1.6.0"}},
		{"python as installed", "python", put(t.TempDir(), site+"README.txt", site+"pip/x.py", site+"pip-24.3.1.dist-info/REQUESTED"), nil},
		{"python", "python", put(t.TempDir(), site+"pip-24.3.1.dist-info/METADATA", site+"rich-14.0.0.dist-info/REQUESTED", site+"markdown_it_py-3.0.0.dist-info/METADATA"), []string{"rich 14.0.0"}},
		{"python, nothing marked", "python", put(t.TempDir(), site+"idna-3.4.dist-info/METADATA", site+"six-1.17.0.egg-info/PKG-INFO"), []string{"idna 3.4", "six 1.17.0"}},
		{"go", "go", put(t.TempDir(), "bin/go", "bin/gofmt", "bin/gopls"), []string{"gopls "}},
		{"asdf's go", "go", put(t.TempDir(), "go/bin/go", "bin/hello", "packages/bin/dlv"), []string{"hello ", "dlv "}},
		{"nothing there", "node", t.TempDir(), nil},
	} {
		var got []string
		for _, p := range RuntimePackages(c.runtime, c.root) {
			if p.Kind != contract.PinRuntimePackage || !filepath.IsAbs(p.Path) {
				t.Errorf("%s: %+v", c.name, p)
			}
			got = append(got, p.Name+" "+p.Version)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
