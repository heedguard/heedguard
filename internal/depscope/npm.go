package depscope

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

type npmManifest struct {
	Name                 string            `json:"name"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type npmPackage struct {
	npmManifest
	Version     string `json:"version"`
	Dev         bool   `json:"dev"`
	DevOptional bool   `json:"devOptional"`
	Link        bool   `json:"link"`
	Resolved    string `json:"resolved"`
}

// npmGraph reads package-lock.json and npm-shrinkwrap.json. Versions 2 and
// 3 list every installed package by its path under node_modules with its
// declared ranges and dev flags; version 1 nests them, and needs the
// package.json next to it to know which are direct.
func npmGraph(path string, read func() ([]byte, error), l *Lockfile) (*graph, error) {
	b, err := read()
	if err != nil {
		return nil, err
	}
	var lock struct {
		LockfileVersion int                        `json:"lockfileVersion"`
		Packages        map[string]npmPackage      `json:"packages"`
		Dependencies    map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, err
	}
	l.Format = fmt.Sprintf("npm v%d", lock.LockfileVersion)
	pkgs := lock.Packages
	if lock.LockfileVersion < 2 || pkgs == nil {
		var err error
		if pkgs, err = npmV1Packages(b); err != nil {
			return nil, err
		}
		var man npmManifest
		if m := readSibling(path, "package.json"); m != nil && json.Unmarshal(m, &man) == nil {
			pkgs[""] = npmPackage{npmManifest: man}
		} else {
			l.Note = "npm v1 without package.json: direct dependencies unknown"
		}
		// v1 marks dev but not devOptional: optional entries of a dev tree
		// are reported as dev too, which is what v1 installs.
	}
	if len(pkgs) > MaxNodes {
		l.Note = fmt.Sprintf("over %d entries: not classified", MaxNodes)
		return nil, nil
	}

	g := newGraph()
	g.rangesKnown = true
	importer := func(k string) bool { return k == "" || !strings.Contains(k, "node_modules/") }
	for k, p := range pkgs {
		if importer(k) {
			continue
		}
		name := p.Name
		if name == "" {
			name = k[strings.LastIndex(k, "node_modules/")+len("node_modules/"):]
		}
		n := g.add(k, name, p.Version)
		switch {
		case p.Link:
			n.skip = true // a workspace, linked: its importer entry holds it
		case p.Dev:
			n.scope = Development
		default:
			n.scope = Production // devOptional is production: it installs without dev
		}
	}
	resolve := func(from, name string) string { return npmResolve(pkgs, from, name) }
	for k, p := range pkgs {
		if importer(k) || p.Link {
			continue
		}
		n := g.nodes[k]
		for _, deps := range []map[string]string{p.Dependencies, p.OptionalDependencies, p.PeerDependencies} {
			for name, rng := range deps {
				n.edges = append(n.edges, edge{to: resolve(k, name), rng: rng})
			}
		}
	}
	for k, p := range pkgs {
		if !importer(k) {
			continue
		}
		for _, deps := range []map[string]string{p.Dependencies, p.OptionalDependencies, p.PeerDependencies} {
			for name, spec := range deps {
				if to := resolve(k, name); to != "" {
					g.prodRoots = append(g.prodRoots, to)
					g.declare(to, k, spec)
				}
			}
		}
		for name, spec := range p.DevDependencies {
			if to := resolve(k, name); to != "" {
				g.devRoots = append(g.devRoots, to)
				g.declare(to, k, spec)
			}
		}
	}
	return g, nil
}

// NPMPaths returns where a package-lock.json or npm-shrinkwrap.json puts a
// package, as paths under its folder with forward slashes, sorted, and
// whether it marks any with an install script. ok is false when the format,
// version 1, does not say, or the file cannot be read.
func NPMPaths(file, name, version string) (paths []string, script, ok bool) {
	b, err := readLimited(file)
	if err != nil {
		return nil, false, false
	}
	var lock struct {
		Packages map[string]struct {
			Name             string `json:"name"`
			Version          string `json:"version"`
			Link             bool   `json:"link"`
			HasInstallScript bool   `json:"hasInstallScript"`
		} `json:"packages"`
	}
	if json.Unmarshal(b, &lock) != nil || lock.Packages == nil {
		return nil, false, false
	}
	for k, p := range lock.Packages {
		_, last, in := cutLast(k, "node_modules/")
		if !in || p.Link || p.Version != version || p.Name != name && (p.Name != "" || last != name) {
			continue
		}
		paths, script = append(paths, k), script || p.HasInstallScript
	}
	slices.Sort(paths)
	return paths, script, true
}

func cutLast(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// npmResolve finds the package name required from the install path from,
// the way Node does: <from>/node_modules/<name>, then each parent folder up
// to the root. A link resolves to nothing: workspaces are importers.
func npmResolve(pkgs map[string]npmPackage, from, name string) string {
	dir := from
	for range 256 {
		cand := "node_modules/" + name
		if dir != "" {
			cand = dir + "/node_modules/" + name
		}
		if p, ok := pkgs[cand]; ok {
			if p.Link {
				return ""
			}
			return cand
		}
		switch {
		case dir == "":
			return ""
		case strings.Contains(dir, "/node_modules/"):
			dir = dir[:strings.LastIndex(dir, "/node_modules/")]
		case strings.HasPrefix(dir, "node_modules/"):
			dir = ""
		case strings.Contains(dir, "/"):
			dir = dir[:strings.LastIndex(dir, "/")]
		default:
			dir = ""
		}
	}
	return ""
}

// npmV1Packages flattens a v1 tree into v2-style install paths.
func npmV1Packages(b []byte) (map[string]npmPackage, error) {
	type v1dep struct {
		Version      string                     `json:"version"`
		Dev          bool                       `json:"dev"`
		Requires     map[string]string          `json:"requires"`
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	var lock struct {
		Dependencies map[string]json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, err
	}
	out := map[string]npmPackage{}
	var walk func(prefix string, deps map[string]json.RawMessage, depth int) error
	walk = func(prefix string, deps map[string]json.RawMessage, depth int) error {
		if depth > 64 || len(out) > MaxNodes {
			return nil
		}
		for name, raw := range deps {
			var d v1dep
			if err := json.Unmarshal(raw, &d); err != nil {
				return err
			}
			k := "node_modules/" + name
			if prefix != "" {
				k = prefix + "/node_modules/" + name
			}
			out[k] = npmPackage{npmManifest: npmManifest{Name: name, Dependencies: d.Requires}, Version: d.Version, Dev: d.Dev}
			if err := walk(k, d.Dependencies, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return out, walk("", lock.Dependencies, 0)
}
