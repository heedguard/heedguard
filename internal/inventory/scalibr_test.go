package inventory

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/heedguard/heedguard/internal/walk"
)

func summarize(r *Result, root string) (pkgs, rejected []string) {
	for _, p := range r.Packages {
		rel, _ := filepath.Rel(root, p.Location)
		pkgs = append(pkgs, fmt.Sprintf("%s %s %s %s %s", p.Source, p.Ecosystem, p.Name, p.Version, rel))
	}
	for _, x := range r.Rejected {
		rel, _ := filepath.Rel(root, x.Location)
		rejected = append(rejected, x.Source+" "+rel+" "+x.Reason)
	}
	sort.Strings(pkgs)
	sort.Strings(rejected)
	return
}

func TestLockfiles(t *testing.T) {
	root, _ := filepath.Abs("testdata/lockfiles")
	w := walk.Walk([]walk.Root{{Path: root}}, walk.Options{})
	r := Collect(Env{}, []Collector{Lockfiles{Files: w.Candidates}})
	if len(r.Errors) > 0 {
		t.Fatalf("errors: %v", r.Errors)
	}
	pkgs, rejected := summarize(r, root)
	want := []string{
		"go-mod Go github.com/pkg/errors 0.9.1 gomod/go.mod",
		"go-mod Go golang.org/x/net 0.20.0 gomod/go.mod",
		"npm-lockfile npm @scope/pkg 2.0.0 npm/package-lock.json",
		"npm-lockfile npm chalk 5.3.0 pnpm/pnpm-lock.yaml",
		"npm-lockfile npm is-number 6.0.0 bun/bun.lock",
		"npm-lockfile npm is-odd 3.0.1 bun/bun.lock",
		"npm-lockfile npm left-pad 1.3.0 yarn/yarn.lock",
		"npm-lockfile npm lodash 4.17.20 npm/package-lock.json",
		"pypi-lockfile PyPI click 8.1.7 pdm/pdm.lock",
		"pypi-lockfile PyPI django 4.2.1 req/requirements-dev.txt",
		"pypi-lockfile PyPI flask 2.0.1 pipenv/Pipfile.lock",
		"pypi-lockfile PyPI httpx 0.27.0 uv/uv.lock",
		"pypi-lockfile PyPI pytest 7.4.0 pipenv/Pipfile.lock",
		"pypi-lockfile PyPI requests 2.31.0 poetry/poetry.lock",
	}
	if strings.Join(pkgs, "\n") != strings.Join(want, "\n") {
		t.Errorf("packages:\n%s\nwant:\n%s", strings.Join(pkgs, "\n"), strings.Join(want, "\n"))
	}
	wantRej := []string{
		`npm-lockfile npm/package-lock.json bad name or version "evil" "1.0.0; rm -rf ~"`,
		`pypi-lockfile req/requirements-dev.txt no exact version for "numpy"`,
	}
	if strings.Join(rejected, "\n") != strings.Join(wantRej, "\n") {
		t.Errorf("rejected:\n%s\nwant:\n%s", strings.Join(rejected, "\n"), strings.Join(wantRej, "\n"))
	}
}

func TestInstalled(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("brew/Cellar/jq/1.7.1/INSTALL_RECEIPT.json", `{"installed_on_request":true,"source":{"tap":"homebrew/core"}}`)
	write("brew/Cellar/oniguruma/6.9.9/INSTALL_RECEIPT.json", `{"installed_on_request":false,"source":{"tap":"homebrew/core"}}`)
	write("brew/Cellar/jq/1.7.1/bin/jq", "")
	write("brew/Caskroom/firefox/120.0/firefox.wrapper.sh", "")
	write("py/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: requests\nVersion: 2.31.0\n")
	write("py/lib/python3.12/site-packages/evil-1.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: evil$(id)\nVersion: 1.0\n")
	// A Go binary: this test binary, built from this module.
	self, _ := os.Executable()
	src, _ := os.Open(self)
	defer src.Close()
	os.MkdirAll(filepath.Join(root, "gobin"), 0o755)
	dst, _ := os.OpenFile(filepath.Join(root, "gobin", "tool"), os.O_CREATE|os.O_WRONLY, 0o755)
	io.Copy(dst, src)
	dst.Close()

	env := Env{
		BrewPrefixes: []string{filepath.Join(root, "brew")},
		SitePackages: []string{filepath.Join(root, "py/lib/python3*/site-packages")},
		GoBinDirs:    []string{filepath.Join(root, "gobin")},
	}
	r := Collect(env, []Collector{Installed{}})
	if len(r.Errors) > 0 {
		t.Fatalf("errors: %v", r.Errors)
	}
	pkgs, rejected := summarize(r, root)
	all := strings.Join(pkgs, "\n")
	for _, w := range []string{
		"homebrew-formula Homebrew jq 1.7.1 brew/Cellar/jq/1.7.1/INSTALL_RECEIPT.json",
		"homebrew-formula Homebrew oniguruma 6.9.9 brew/Cellar/oniguruma/6.9.9/INSTALL_RECEIPT.json",
		"pypi-installed PyPI requests 2.31.0 py/lib/python3.12/site-packages/requests-2.31.0.dist-info/METADATA",
		"go-binary Go stdlib " + strings.TrimPrefix(runtime.Version(), "go") + " gobin/tool",
		"go-binary Go github.com/google/osv-scalibr 0.5.4 gobin/tool",
	} {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in:\n%s", w, all)
		}
	}
	if strings.Contains(all, "firefox") {
		t.Error("a cask was reported as a formula")
	}
	for _, p := range r.Packages {
		if p.Name == "jq" && (p.Direct == nil || !*p.Direct || p.Tap != "homebrew/core") {
			t.Errorf("jq receipt not read: %+v", p)
		}
	}
	if len(rejected) != 2 || !strings.Contains(strings.Join(rejected, "\n"), `evil$(id)`) {
		t.Errorf("rejected: %v", rejected)
	}
}

func TestRejectedReasons(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "sp/x-1.0.dist-info/METADATA")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte("Metadata-Version: 2.1\nName: evil$(id)\nVersion: 1.0\n"), 0o644)
	r := Collect(Env{SitePackages: []string{filepath.Join(root, "sp")}}, []Collector{Installed{}})
	if len(r.Rejected) != 1 || !strings.Contains(r.Rejected[0].Reason, `"evil$(id)"`) {
		t.Fatalf("%+v", r.Rejected)
	}
}
