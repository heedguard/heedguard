package scan

// What the disk says about a malicious package that a lockfile names: is
// there a copy, and does it have an install script. No package manager
// leaves a trace that a script ran, so that is never claimed: npm 11 runs it
// and npm 12 blocks it, and what they write is the same.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/depscope"
	"github.com/heedguard/heedguard/internal/safeio"
	"github.com/heedguard/heedguard/internal/walk"
)

// maxPackageJSON bounds the package.json of an installed package.
const maxPackageJSON = 4 << 20

// installOf returns the contract's Install of a package of this Mac that is
// in a project's npm lockfile: InstallAbsent, InstallScript, or "" when
// neither is known.
func installOf(p *Package) string {
	if p.Machine != "" || p.Until != "" || p.Ecosystem != "npm" || !fromLockfile(p.Source) || walk.CloudOnly(p.Path) {
		return ""
	}
	if info, err := os.Lstat(p.Path); err != nil || !info.Mode().IsRegular() {
		return "" // its disk may not be connected
	}
	dir := filepath.Dir(p.Path)
	for _, pnp := range []string{".pnp.cjs", ".pnp.js"} {
		if !gone(filepath.Join(dir, pnp)) {
			return "" // Yarn runs packages from its cache
		}
	}
	modules := filepath.Join(dir, "node_modules")
	copies, marked, all := copiesOf(p, dir, modules)
	installed, unknown := false, false
	for _, c := range copies {
		switch version, script, err := readPackage(c); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			unknown = true
		case version == p.Version:
			installed = true
			// The lockfile's mark too: malware may take the script out of
			// its package.json after it runs.
			marked = marked || script
		}
	}
	switch {
	case installed && marked && !blocked(modules, p):
		return contract.InstallScript
	case installed || unknown:
		return ""
	case all || gone(modules):
		return contract.InstallAbsent
	}
	return ""
}

// hasScript reports whether a package brings a script that runs when it is
// installed, by the mark of its lockfile or the copy on disk. Only npm's: in
// crates.io and RubyGems one package in five or ten builds something, so it
// says nothing there. What pnpm did not run does not count. builds keeps what
// was read of each pnpm lockfile.
func hasScript(p *Package, builds map[string]map[string]bool) bool {
	if p.Machine != "" || p.Until != "" || p.Ecosystem != "npm" || walk.CloudOnly(p.Path) {
		return false
	}
	if !fromLockfile(p.Source) {
		if filepath.Base(p.Path) != "package.json" {
			return false
		}
		dir := filepath.Dir(p.Path) // a global package's
		version, script, err := readPackage(dir)
		return err == nil && version == p.Version && script &&
			!blocked(strings.TrimSuffix(dir, string(filepath.Separator)+filepath.FromSlash(p.Name)), p)
	}
	dir := filepath.Dir(p.Path)
	modules := filepath.Join(dir, "node_modules")
	copies, script, _ := copiesOf(p, dir, modules)
	if filepath.Base(p.Path) == "pnpm-lock.yaml" {
		if _, ok := builds[p.Path]; !ok {
			builds[p.Path] = depscope.PNPMBuilds(p.Path)
		}
		script = builds[p.Path][p.Name+"@"+p.Version]
	}
	for _, c := range copies {
		if script {
			break
		}
		version, s, err := readPackage(c)
		script = err == nil && version == p.Version && s
	}
	return script && !blocked(modules, p)
}

// copiesOf returns the folders where a package would be installed, whether
// the lockfile says that it has an install script, and whether those are all
// the places it can be.
func copiesOf(p *Package, dir, modules string) (copies []string, marked, all bool) {
	switch filepath.Base(p.Path) {
	case "package-lock.json", "npm-shrinkwrap.json":
		at, marked, ok := depscope.NPMPaths(p.Path, p.Name, p.Version)
		if ok {
			for _, k := range at {
				// The lockfile is not trusted to point elsewhere.
				if k != path.Clean(k) || !filepath.IsLocal(filepath.FromSlash(k)) {
					return nil, false, false
				}
				copies = append(copies, filepath.Join(dir, filepath.FromSlash(k)))
			}
			return copies, marked, len(copies) > 0
		}
	case "pnpm-lock.yaml":
		// node_modules/.pnpm/@scope+name@1.0.0_peers/node_modules/@scope/name
		store := filepath.Join(modules, ".pnpm")
		if entries, err := os.ReadDir(store); err == nil {
			want := strings.ReplaceAll(p.Name, "/", "+") + "@" + p.Version
			for _, e := range entries {
				if rest, ok := strings.CutPrefix(e.Name(), want); ok && (rest == "" || rest[0] == '_' || rest[0] == '(') {
					copies = append(copies, filepath.Join(store, e.Name(), "node_modules", filepath.FromSlash(p.Name)))
				}
			}
			// pnpm cuts long names and ends them with a hash.
			return copies, false, len(want) < 60
		}
	}
	// Hoisted, or nested below another one that is not looked for.
	return []string{filepath.Join(modules, filepath.FromSlash(p.Name))}, false, false
}

// readPackage reads the package.json of an installed package.
func readPackage(dir string) (version string, script bool, err error) {
	b, err := safeio.ReadFile(filepath.Join(dir, "package.json"), maxPackageJSON)
	if err != nil {
		return "", false, err
	}
	var man struct {
		Version string         `json:"version"`
		Scripts map[string]any `json:"scripts"`
		Gypfile *bool          `json:"gypfile"`
	}
	if err := json.Unmarshal(b, &man); err != nil {
		return "", false, err
	}
	for _, s := range []string{"preinstall", "install", "postinstall"} {
		if _, ok := man.Scripts[s]; ok {
			return man.Version, true, nil
		}
	}
	// With a binding.gyp and no script of its own, the install script is
	// node-gyp's.
	if man.Gypfile == nil || *man.Gypfile {
		if info, err := os.Lstat(filepath.Join(dir, "binding.gyp")); err == nil && info.Mode().IsRegular() {
			return man.Version, true, nil
		}
	}
	return man.Version, false, nil
}

// blocked reports whether pnpm noted that it did not run a package's
// install script. It is the only one that notes it.
func blocked(modules string, p *Package) bool {
	b, err := safeio.ReadFile(filepath.Join(modules, ".modules.yaml"), maxPackageJSON)
	if err != nil {
		return false
	}
	var state struct {
		Ignored []string `yaml:"ignoredBuilds"`
	}
	if yaml.Unmarshal(b, &state) != nil {
		return false
	}
	want := p.Name + "@" + p.Version
	return slices.ContainsFunc(state.Ignored, func(s string) bool {
		rest, ok := strings.CutPrefix(s, want)
		return ok && (rest == "" || rest[0] == '(')
	})
}

// gone reports whether there is surely nothing at a path.
func gone(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, fs.ErrNotExist)
}
