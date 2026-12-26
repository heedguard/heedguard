package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// NPMGlobal reads globally installed npm packages.
//
// It finds the global node_modules of each manager (Volta, nvm, Homebrew's
// node and a custom `prefix` in ~/.npmrc) and reads every package.json in
// them, nested dependencies included. Top-level packages are marked direct.
// Volta also keeps the package managers it installs (npm, pnpm, yarn) as
// one package folder per version, tools/image/<tool>/<version>/.
// Symlinked packages (`npm link`) are not followed: they point at a working
// copy, whose lockfile the repo scan already covers.
type NPMGlobal struct{}

const npmMaxDepth = 32

func (NPMGlobal) Name() string { return "npm-global" }

// npmRoot is a node_modules folder, or with pkgDir a single package folder.
type npmRoot struct {
	manager, path string
	pkgDir        bool
}

// npmGlobalRoots returns the global node_modules folders that exist.
func npmGlobalRoots(env Env) []npmRoot {
	var roots []npmRoot
	glob := func(manager, pattern string) {
		ms, _ := filepath.Glob(pattern)
		for _, m := range ms {
			if isDir(m) {
				roots = append(roots, npmRoot{manager: manager, path: m})
			}
		}
	}
	if env.VoltaHome != "" {
		glob("volta", filepath.Join(env.VoltaHome, "tools/image/packages/*/lib/node_modules"))
		glob("volta", filepath.Join(env.VoltaHome, "tools/image/packages/@*/*/lib/node_modules"))
		glob("volta", filepath.Join(env.VoltaHome, "tools/image/node/*/lib/node_modules"))
		for _, tool := range []string{"npm", "pnpm", "yarn"} {
			ms, _ := filepath.Glob(filepath.Join(env.VoltaHome, "tools/image", tool, "*"))
			for _, m := range ms {
				if isDir(m) {
					roots = append(roots, npmRoot{manager: "volta", path: m, pkgDir: true})
				}
			}
		}
	}
	if env.NVMDir != "" {
		glob("nvm", filepath.Join(env.NVMDir, "versions/node/*/lib/node_modules"))
	}
	for _, p := range env.BrewPrefixes {
		glob("homebrew", filepath.Join(p, "lib/node_modules"))
	}
	if p := npmrcPrefix(env.Home); p != "" {
		glob("npm-prefix", filepath.Join(p, "lib/node_modules"))
	}
	return roots
}

func (n NPMGlobal) Collect(env Env, r *Result) {
	for _, root := range npmGlobalRoots(env) {
		r.Roots = append(r.Roots, Root{Source: n.Name(), Path: root.path, Note: root.manager})
		if root.pkgDir {
			n.pkg(root, root.path, 0, r)
			continue
		}
		n.modules(root, root.path, 0, r)
	}
}

// modules reads the packages in one node_modules folder.
func (n NPMGlobal) modules(root npmRoot, dir string, depth int, r *Result) {
	if depth > npmMaxDepth {
		r.reject(n.Name(), dir, "node_modules nested too deep")
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		r.errorf(err)
		return
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !e.IsDir() { // .bin, .package-lock.json, links
			continue
		}
		p := filepath.Join(dir, name)
		if strings.HasPrefix(name, "@") {
			scoped, err := os.ReadDir(p)
			if err != nil {
				r.errorf(err)
				continue
			}
			for _, s := range scoped {
				if s.IsDir() {
					n.pkg(root, filepath.Join(p, s.Name()), depth, r)
				}
			}
			continue
		}
		n.pkg(root, p, depth, r)
	}
}

func (n NPMGlobal) pkg(root npmRoot, dir string, depth int, r *Result) {
	loc := filepath.Join(dir, "package.json")
	var m struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := readJSON(loc, &m); err != nil {
		if !os.IsNotExist(err) {
			r.reject(n.Name(), loc, "unreadable package.json")
		}
		return
	}
	switch {
	case CheckPath(loc) != "":
		r.reject(n.Name(), loc, CheckPath(loc))
	case !npmNameRe.MatchString(m.Name) || len(m.Name) > 214 || !npmVersionRe.MatchString(m.Version):
		r.reject(n.Name(), loc, fmt.Sprintf("bad name or version %q %q", m.Name, m.Version))
	default:
		r.Packages = append(r.Packages, Package{Ecosystem: "npm", Name: m.Name, Version: m.Version, Source: n.Name(),
			Location: loc, Direct: boolp(depth == 0), Manager: root.manager})
	}
	if nm := filepath.Join(dir, "node_modules"); isDir(nm) {
		n.modules(root, nm, depth+1, r)
	}
}

// npmrcPrefix reads `prefix=` from ~/.npmrc, where a custom global prefix usually lives.
func npmrcPrefix(home string) string {
	if home == "" {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(home, ".npmrc"))
	if err != nil || len(b) > 1<<20 {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.TrimSpace(k) != "prefix" {
			continue
		}
		v = strings.TrimSpace(v)
		if rest, ok := strings.CutPrefix(v, "~/"); ok {
			v = filepath.Join(home, rest)
		}
		if filepath.IsAbs(v) {
			return filepath.Clean(v)
		}
	}
	return ""
}
