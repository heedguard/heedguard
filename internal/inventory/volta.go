package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/safeio"
)

// Kinds of contract.Pin.
const (
	PinVoltaTool    = "volta-tool"
	PinVoltaProject = "volta-project"
	// A pnpm tool left from before Volta ran pnpm as a package manager:
	// Volta runs pnpm itself as the manager, but its other
	// commands (pnpx) still from the tool, on the tool's Node.
	PinVoltaLeftover = "volta-leftover"
)

var nodeVersionRe = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$`)

// VoltaPins finds what asks Volta for each Node version: a global
// tool is pinned to the default Node of when it was installed, and Volta
// downloads that version again whenever the tool runs; a project's
// "volta.node" does the same when node runs in it. Removing the version
// does not last while they ask for it. manifests are the package.json
// files the walk found.
//
// pnpm and yarn are not tools when Volta runs them as package managers:
// always for yarn, and for pnpm once a default one is set, which only
// Volta's pnpm support does. Then a "pnpm" tool is a leftover of before
// it: installing it again would change the default pnpm instead, but pnpx
// still runs from it, so it is a PinVoltaLeftover, to remove.
//
// Every value is untrusted: an exact version or
// nothing, and names only as text; the fix validates them again.
func VoltaPins(voltaHome string, manifests []string) map[string][]contract.Pin {
	pins := map[string][]contract.Pin{}
	if voltaHome == "" {
		return pins
	}
	// Tools: tools/user/packages/<name>.json and @scope/<name>.json.
	var platform struct {
		PNPM string `json:"pnpm"`
	}
	_ = readJSON(filepath.Join(voltaHome, "tools/user/platform.json"), &platform)
	leftover := platform.PNPM != ""
	dir := filepath.Join(voltaHome, "tools/user/packages")
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	scoped, _ := filepath.Glob(filepath.Join(dir, "@*", "*.json"))
	for _, f := range append(files, scoped...) {
		var t struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			Platform struct {
				Node string `json:"node"`
			} `json:"platform"`
		}
		if readJSON(f, &t) != nil || !nodeVersionRe.MatchString(t.Platform.Node) || !plain(t.Name, 214) || !plain(t.Version, 128) || t.Name == "yarn" {
			continue
		}
		kind := PinVoltaTool
		if t.Name == "pnpm" && leftover {
			kind = PinVoltaLeftover
		}
		pins[t.Platform.Node] = append(pins[t.Platform.Node], contract.Pin{Kind: kind, Name: t.Name, Version: t.Version, Path: f})
	}
	// Projects: "volta": {"node": "…"} or {"extends": "<path>"}, which
	// Volta follows to another package.json.
	for _, m := range manifests {
		if v := projectNode(m); v != "" {
			pins[v] = append(pins[v], contract.Pin{Kind: PinVoltaProject, Path: filepath.Dir(m)})
		}
	}
	for v := range pins {
		sort.Slice(pins[v], func(i, j int) bool {
			a, b := pins[v][i], pins[v][j]
			if a.Kind != b.Kind {
				return a.Kind > b.Kind // tools, projects, leftovers
			}
			return a.Name+a.Path < b.Name+b.Path
		})
	}
	return pins
}

// VoltaNodes are the Node versions Volta has on this Mac, as far as a fix
// must know them: the default one, "" when there is none, and the
// installed ones.
func VoltaNodes(voltaHome string) (def string, installed []string) {
	if voltaHome == "" {
		return "", nil
	}
	var platform struct {
		Node struct {
			Runtime string `json:"runtime"`
		} `json:"node"`
	}
	if readJSON(filepath.Join(voltaHome, "tools/user/platform.json"), &platform) == nil && nodeVersionRe.MatchString(platform.Node.Runtime) {
		def = platform.Node.Runtime
	}
	dirs, _ := os.ReadDir(filepath.Join(voltaHome, "tools/image/node"))
	for _, d := range dirs {
		if d.IsDir() && nodeVersionRe.MatchString(d.Name()) {
			installed = append(installed, d.Name())
		}
	}
	return def, installed
}

// maxManifest bounds a package.json read for its "volta" key.
const maxManifest = 1 << 20

// projectNode is the Node version a package.json pins, following at most
// four "extends".
func projectNode(path string) string {
	for range 5 {
		b, err := safeio.ReadFile(path, maxManifest)
		if err != nil || !strings.Contains(string(b), `"volta"`) {
			return ""
		}
		var p struct {
			Volta struct {
				Node    string `json:"node"`
				Extends string `json:"extends"`
			} `json:"volta"`
		}
		if json.Unmarshal(b, &p) != nil {
			return ""
		}
		if p.Volta.Node != "" {
			if nodeVersionRe.MatchString(p.Volta.Node) {
				return p.Volta.Node
			}
			return ""
		}
		if p.Volta.Extends == "" || !plain(p.Volta.Extends, 1024) {
			return ""
		}
		next := p.Volta.Extends
		if !filepath.IsAbs(next) {
			next = filepath.Join(filepath.Dir(path), next)
		}
		path = next
	}
	return ""
}

// plain: short valid UTF-8 without control characters.
func plain(s string, max int) bool {
	if s == "" || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
