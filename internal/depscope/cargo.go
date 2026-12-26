package depscope

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// cargoGraph reads Cargo.lock. The packages without a source are
// the workspace's own crates: what they depend on is direct. Cargo.lock
// keeps no ranges, and does not tell development dependencies apart: those
// come from the manifests, the root Cargo.toml and the workspace members
// it lists. A crate no manifest names stays production.
func cargoGraph(path string, read func() ([]byte, error), l *Lockfile) (*graph, error) {
	b, err := read()
	if err != nil {
		return nil, err
	}
	var lock struct {
		Version int `toml:"version"`
		Package []struct {
			Name         string   `toml:"name"`
			Version      string   `toml:"version"`
			Source       string   `toml:"source"`
			Dependencies []string `toml:"dependencies"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(b), &lock); err != nil {
		return nil, err
	}
	l.Format = "cargo"
	g := newGraph()
	byName := map[string][]string{} // name -> node IDs
	var local []string
	for _, p := range lock.Package {
		id := p.Name + "@" + p.Version
		n := g.add(id, p.Name, p.Version)
		if p.Source == "" {
			n.skip = true
			local = append(local, id)
		}
		if !slices.Contains(byName[p.Name], id) {
			byName[p.Name] = append(byName[p.Name], id)
		}
	}
	// A dependency is "name", "name version" or "name version (source)".
	resolve := func(dep string) string {
		f := strings.Fields(dep)
		if len(f) == 0 {
			return ""
		}
		ids := byName[f[0]]
		if len(f) == 1 {
			if len(ids) == 1 {
				return ids[0]
			}
			return ""
		}
		id := f[0] + "@" + f[1]
		if slices.Contains(ids, id) {
			return id
		}
		return ""
	}
	for _, p := range lock.Package {
		n := g.nodes[p.Name+"@"+p.Version]
		for _, d := range p.Dependencies {
			n.edges = append(n.edges, edge{to: resolve(d)})
		}
	}

	prod, dev, ok := cargoManifests(path)
	if !ok {
		l.Note = "Cargo.lock without Cargo.toml: development dependencies unknown"
	}
	for _, id := range local {
		for _, e := range g.nodes[id].edges {
			if e.to == "" || g.nodes[e.to].skip {
				continue
			}
			name := g.nodes[e.to].name
			if dev[name] && !prod[name] {
				g.devRoots = append(g.devRoots, e.to)
			} else {
				g.prodRoots = append(g.prodRoots, e.to)
			}
		}
	}
	return g, nil
}

// cargoManifest is the part of a Cargo.toml the classification needs.
type cargoManifest struct {
	Package   map[string]any `toml:"package"`
	Workspace struct {
		Members []string `toml:"members"`
	} `toml:"workspace"`
	Dependencies      map[string]any `toml:"dependencies"`
	BuildDependencies map[string]any `toml:"build-dependencies"`
	DevDependencies   map[string]any `toml:"dev-dependencies"`
	Target            map[string]struct {
		Dependencies      map[string]any `toml:"dependencies"`
		BuildDependencies map[string]any `toml:"build-dependencies"`
		DevDependencies   map[string]any `toml:"dev-dependencies"`
	} `toml:"target"`
}

// maxMembers bounds how many workspace members are read.
const maxMembers = 500

// cargoManifests returns the crate names the workspace declares for
// production (dependencies and build-dependencies) and for development,
// reading the root Cargo.toml and its members. A renamed dependency counts
// under its real name (package = "…").
func cargoManifests(lockfile string) (prod, dev map[string]bool, ok bool) {
	prod, dev = map[string]bool{}, map[string]bool{}
	dir := filepath.Dir(lockfile)
	var root cargoManifest
	b := readSibling(lockfile, "Cargo.toml")
	if b == nil {
		return prod, dev, false
	}
	if _, err := toml.Decode(string(b), &root); err != nil {
		return prod, dev, false
	}
	manifests := []cargoManifest{root}
	read := 0
	for _, m := range root.Workspace.Members {
		if strings.Contains(m, "..") || filepath.IsAbs(m) {
			continue // a member outside the workspace folder is not read
		}
		matches, _ := filepath.Glob(filepath.Join(dir, filepath.FromSlash(m)))
		for _, md := range matches {
			if read >= maxMembers {
				break
			}
			mb, err := readLimited(filepath.Join(md, "Cargo.toml"))
			if err != nil {
				continue
			}
			var mm cargoManifest
			if _, err := toml.Decode(string(mb), &mm); err == nil {
				manifests = append(manifests, mm)
				read++
			}
		}
	}
	add := func(set map[string]bool, deps map[string]any) {
		for k, v := range deps {
			name := k
			if t, isTable := v.(map[string]any); isTable {
				if p, isStr := t["package"].(string); isStr && p != "" {
					name = p
				}
			}
			set[name] = true
		}
	}
	for _, m := range manifests {
		add(prod, m.Dependencies)
		add(prod, m.BuildDependencies)
		add(dev, m.DevDependencies)
		for _, t := range m.Target {
			add(prod, t.Dependencies)
			add(prod, t.BuildDependencies)
			add(dev, t.DevDependencies)
		}
	}
	return prod, dev, true
}
