package inventory

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/contract"
)

// bundled are the packages that come with a runtime: they are not the
// user's, and the new release brings its own.
var bundled = map[string][]string{
	"node":   {"npm", "corepack"},
	"python": {"pip", "setuptools", "wheel"},
	"go":     {"go", "gofmt"},
}

var distInfoRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._]*)-([^-]+)\.(?:dist|egg)-info$`)

// RuntimePackages are the packages installed inside the runtime at root,
// which its version manager deletes with it: npm's global ones, what pip
// installed in that Python, and the programs of `go install` when mise or
// asdf keep them there. Links count too: the link goes, not what it
// points to. Every name is untrusted, and only shown.
func RuntimePackages(runtime, root string) []contract.Pin {
	var pins []contract.Pin
	add := func(name, version, path string) {
		if !plain(name, 214) || slices.Contains(bundled[runtime], name) {
			return
		}
		if !plain(version, 128) {
			version = ""
		}
		pins = append(pins, contract.Pin{Kind: contract.PinRuntimePackage, Name: name, Version: version, Path: path})
	}
	switch runtime {
	case "node":
		// fnm keeps the release one folder below.
		for _, dir := range []string{"lib/node_modules", "installation/lib/node_modules"} {
			dir = filepath.Join(root, dir)
			for _, name := range visible(dir) {
				if !strings.HasPrefix(name, "@") {
					add(name, npmVersion(filepath.Join(dir, name)), filepath.Join(dir, name))
					continue
				}
				for _, s := range visible(filepath.Join(dir, name)) {
					p := filepath.Join(dir, name, s)
					add(name+"/"+s, npmVersion(p), p)
				}
			}
		}
	case "python":
		dirs, _ := filepath.Glob(filepath.Join(root, "lib/python3*/site-packages"))
		for _, dir := range dirs {
			var asked []contract.Pin
			for _, e := range visible(dir) {
				m := distInfoRe.FindStringSubmatch(e)
				if m == nil {
					continue
				}
				n := len(pins)
				add(m[1], m[2], filepath.Join(dir, e))
				// pip marks what was asked for, not what came with it.
				if _, err := os.Lstat(filepath.Join(dir, e, "REQUESTED")); err == nil && len(pins) > n {
					asked = append(asked, pins[n])
				}
			}
			if len(asked) > 0 {
				pins = asked
			}
		}
	case "go":
		// mise sets GOBIN to the release's own bin; asdf keeps go in a
		// folder of its own, beside bin and packages.
		for _, dir := range []string{"bin", "packages/bin"} {
			dir = filepath.Join(root, dir)
			for _, name := range visible(dir) {
				add(name, "", filepath.Join(dir, name))
			}
		}
	}
	return pins
}

// visible are the names in a folder, sorted, without the hidden ones.
func visible(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var out []string
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return out
}

func npmVersion(dir string) string {
	var m struct {
		Version string `json:"version"`
	}
	if readJSON(filepath.Join(dir, "package.json"), &m) != nil {
		return ""
	}
	return m.Version
}
