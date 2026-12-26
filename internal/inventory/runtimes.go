package inventory

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/heedguard/heedguard/internal/safeio"
)

// Runtimes lists the Node, Python and Go versions that version managers
// have actually installed, not the ones a project declares in .nvmrc or
// .tool-versions. Each manager keeps one folder per version; the
// version is taken from the folder name and validated. Aliases such as
// mise's `lts` or `latest` are symlinks and are skipped. Runtimes installed
// as Homebrew formulae are not listed here: they are formulae.
type Runtimes struct{}

func (Runtimes) Name() string { return "runtime" }

// runtimeSource is one manager's folder of installed versions.
type runtimeSource struct {
	runtime, manager string
	dir              string
	// parse turns a folder name into a version; "" means not a version folder.
	parse func(name string) string
}

var (
	uvPythonRe = regexp.MustCompile(`^cpython-([0-9]+\.[0-9]+\.[0-9]+)-`)
	goToolRe   = regexp.MustCompile(`^toolchain@v0\.0\.1-go([0-9]+\.[0-9]+(\.[0-9]+)?)\.`)
	goSDKRe    = regexp.MustCompile(`^go([0-9]+\.[0-9]+(\.[0-9]+)?)$`)
)

func asIs(name string) string { return name }

func trimV(name string) string { return strings.TrimPrefix(name, "v") }

func submatch(re *regexp.Regexp) func(string) string {
	return func(name string) string {
		if m := re.FindStringSubmatch(name); m != nil {
			return m[1]
		}
		return ""
	}
}

func runtimeSources(env Env) []runtimeSource {
	h := env.Home
	mise := filepath.Join(h, ".local/share/mise/installs")
	asdf := filepath.Join(h, ".asdf/installs")
	var s []runtimeSource
	if env.VoltaHome != "" {
		s = append(s, runtimeSource{"node", "volta", filepath.Join(env.VoltaHome, "tools/image/node"), asIs})
	}
	if env.NVMDir != "" {
		s = append(s, runtimeSource{"node", "nvm", filepath.Join(env.NVMDir, "versions/node"), trimV})
	}
	if h == "" {
		return s
	}
	return append(s,
		runtimeSource{"node", "fnm", filepath.Join(h, ".local/share/fnm/node-versions"), trimV},
		runtimeSource{"node", "mise", filepath.Join(mise, "node"), asIs},
		runtimeSource{"node", "asdf", filepath.Join(asdf, "nodejs"), asIs},
		runtimeSource{"python", "pyenv", filepath.Join(h, ".pyenv/versions"), asIs},
		runtimeSource{"python", "uv", filepath.Join(h, ".local/share/uv/python"), submatch(uvPythonRe)},
		runtimeSource{"python", "mise", filepath.Join(mise, "python"), asIs},
		runtimeSource{"python", "asdf", filepath.Join(asdf, "python"), asIs},
		runtimeSource{"go", "go-toolchain", filepath.Join(h, "go/pkg/mod/golang.org"), submatch(goToolRe)},
		runtimeSource{"go", "golang.org/dl", filepath.Join(h, "sdk"), submatch(goSDKRe)},
		runtimeSource{"go", "mise", filepath.Join(mise, "go"), asIs},
		runtimeSource{"go", "asdf", filepath.Join(asdf, "golang"), asIs},
	)
}

func (rt Runtimes) Collect(env Env, r *Result) {
	for _, src := range runtimeSources(env) {
		entries, err := os.ReadDir(src.dir)
		if err != nil {
			r.errorf(err)
			continue
		}
		r.Roots = append(r.Roots, Root{Source: rt.Name(), Path: src.dir, Note: src.runtime + "/" + src.manager})
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") { // aliases are symlinks
				continue
			}
			ver := src.parse(e.Name())
			if ver == "" {
				continue
			}
			loc := filepath.Join(src.dir, e.Name())
			rt.add(src.runtime, src.manager, ver, loc, r)
			if src.manager == "uv" {
				r.Packages[len(r.Packages)-1].Tool = uvInstall(env)
			}
		}
	}
	// The official Go installer.
	if env.GoInstallDir != "" {
		if v, err := goVersionFile(filepath.Join(env.GoInstallDir, "VERSION")); err == nil {
			rt.add("go", "go-installer", v, env.GoInstallDir, r)
		}
	}
}

func (rt Runtimes) add(runtime, manager, ver, loc string, r *Result) {
	if why := CheckPath(loc); why != "" {
		r.reject(rt.Name(), loc, why)
		return
	}
	if !runtimeVerRe.MatchString(ver) {
		r.reject(rt.Name(), loc, fmt.Sprintf("bad %s version %q", runtime, ver))
		return
	}
	r.Packages = append(r.Packages, Package{Ecosystem: "runtime", Name: runtime, Version: strings.TrimPrefix(ver, "v"),
		Source: rt.Name(), Location: loc, Manager: manager})
}

// uvInstall says how uv itself was installed, for its fix command to update
// it first: uv only downloads the Python builds it knew of when it was
// built. "uv-installer" is Astral's installer, which leaves a
// receipt; "homebrew" a formula's link; "" unknown.
func uvInstall(env Env) string {
	if env.Home != "" {
		if _, err := os.Stat(filepath.Join(env.Home, ".config/uv/uv-receipt.json")); err == nil {
			return "uv-installer"
		}
	}
	for _, p := range env.BrewPrefixes {
		if t, err := filepath.EvalSymlinks(filepath.Join(p, "bin/uv")); err == nil && strings.Contains(t, "/Cellar/uv/") {
			return "homebrew"
		}
	}
	return ""
}

// goVersionFile reads the first line of Go's VERSION file ("go1.25.3").
func goVersionFile(path string) (string, error) {
	f, err := safeio.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	if !sc.Scan() {
		return "", fmt.Errorf("%s: empty", path)
	}
	if m := goSDKRe.FindStringSubmatch(strings.TrimSpace(sc.Text())); m != nil {
		return m[1], nil
	}
	return "", fmt.Errorf("%s: no version", path)
}

// runtimeAdvisories names the packages a runtime's advisories are filed
// under: Node.js, CPython, and Go's standard library and go command.
var runtimeAdvisories = map[string][][2]string{
	"node":   {{"Node", "node"}},
	"python": {{"CPython", "python"}},
	"go":     {{"Go", "stdlib"}, {"Go", "toolchain"}},
}

// Checked returns the packages p is checked as: itself, for a runtime the
// packages its advisories name, for Safari the browser in SOFA's feed,
// and for an editor extension also the Marketplace's list of removals.
func (p Package) Checked() []Package {
	if p.Ecosystem == "macOS-app" && p.Name == "com.apple.Safari" {
		q := p
		q.Ecosystem, q.Name, q.Direct = "Safari", "Safari", boolp(true)
		return []Package{q}
	}
	if p.Ecosystem == "VSCode" {
		// OSV's malicious extensions of the editor's registry, and for
		// Microsoft's Marketplace its removals.
		q := p
		if p.Kind == "open-vsx" {
			q.Name = "open-vsx.org/" + p.Name
			return []Package{q}
		}
		q.Ecosystem = "VSMarketplace"
		return []Package{p, q}
	}
	as := runtimeAdvisories[p.Name]
	if p.Source != "runtime" || len(as) == 0 {
		return []Package{p}
	}
	out := make([]Package, 0, len(as))
	for _, a := range as {
		q := p
		q.Ecosystem, q.Name, q.Direct = a[0], a[1], boolp(true)
		out = append(out, q)
	}
	return out
}
