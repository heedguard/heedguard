package depscope

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// Python lockfiles. A dependency group other than the main one (poetry's
// groups, uv's and PEP 735's dependency-groups, pdm's dev groups, Pipfile's
// develop) is development: none of them is installed to run the project.

var pep508Re = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*\(?([^;()]*)\)?`)

// pep508 splits "requests[socks] >=2.0,<3 ; python_version>'3'" into its
// name and range.
func pep508(s string) (name, rng string) {
	m := pep508Re.FindStringSubmatch(s)
	if m == nil {
		return "", ""
	}
	return m[1], strings.TrimSpace(m[3])
}

// pyproject holds the declarations of pyproject.toml the classification
// needs, in poetry's and in the standard (PEP 621, PEP 735) forms.
type pyproject struct {
	Project struct {
		Dependencies         []string            `toml:"dependencies"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
	} `toml:"project"`
	DependencyGroups map[string][]any `toml:"dependency-groups"`
	Tool             struct {
		Poetry struct {
			Dependencies    map[string]any `toml:"dependencies"`
			DevDependencies map[string]any `toml:"dev-dependencies"`
			Group           map[string]struct {
				Dependencies map[string]any `toml:"dependencies"`
			} `toml:"group"`
		} `toml:"poetry"`
		PDM struct {
			DevDependencies map[string][]string `toml:"dev-dependencies"`
		} `toml:"pdm"`
	} `toml:"tool"`
}

// pyRoots returns the normalized names declared for production and for
// development, whether pyproject.toml was there, and what each name is
// declared as: a range, "*" for none, nothing when it is not a
// version (a path, a git URL, several constraints).
func pyRoots(lockfile string) (prod, dev []string, specs map[string][]string, ok bool) {
	b := readSibling(lockfile, "pyproject.toml")
	if b == nil {
		return nil, nil, nil, false
	}
	var p pyproject
	if _, err := toml.Decode(string(b), &p); err != nil {
		return nil, nil, nil, false
	}
	specs = map[string][]string{}
	add := func(list *[]string, name string) {
		if name != "" && !strings.EqualFold(name, "python") {
			*list = append(*list, normalizePyPI(name))
		}
	}
	spec := func(name, rng string) {
		if name == "" || strings.EqualFold(name, "python") {
			return
		}
		if rng == "" {
			rng = "*"
		}
		n := normalizePyPI(name)
		if !slices.Contains(specs[n], rng) {
			specs[n] = append(specs[n], rng)
		}
	}
	pep := func(list *[]string, d string) {
		n, rng := pep508(d)
		add(list, n)
		spec(n, rng)
	}
	// poetry's value is a version string, or a table with one.
	poetry := func(list *[]string, deps map[string]any) {
		for n, v := range deps {
			add(list, n)
			switch x := v.(type) {
			case string:
				spec(n, strings.TrimSpace(x))
			case map[string]any:
				if s, isStr := x["version"].(string); isStr {
					spec(n, strings.TrimSpace(s))
				}
			}
		}
	}
	for _, d := range p.Project.Dependencies {
		pep(&prod, d)
	}
	for _, ds := range p.Project.OptionalDependencies {
		for _, d := range ds {
			pep(&prod, d)
		}
	}
	poetry(&prod, p.Tool.Poetry.Dependencies)
	poetry(&dev, p.Tool.Poetry.DevDependencies)
	for g, grp := range p.Tool.Poetry.Group {
		if g == "main" {
			poetry(&prod, grp.Dependencies)
		} else {
			poetry(&dev, grp.Dependencies)
		}
	}
	for _, ds := range p.Tool.PDM.DevDependencies {
		for _, d := range ds {
			pep(&dev, d)
		}
	}
	for _, ds := range p.DependencyGroups {
		for _, d := range ds {
			if s, isStr := d.(string); isStr {
				pep(&dev, s)
			}
		}
	}
	return prod, dev, specs, true
}

// byName links edges and roots given as names to every version of that
// name in the graph.
type byName map[string][]string

func (b byName) ids(name string) []string { return b[normalizePyPI(name)] }

func pyNodes(g *graph, name, version string, idx byName) string {
	id := normalizePyPI(name) + "@" + version
	g.add(id, name, version)
	if !slices.Contains(idx[normalizePyPI(name)], id) {
		idx[normalizePyPI(name)] = append(idx[normalizePyPI(name)], id)
	}
	return id
}

func pyAddRoots(g *graph, idx byName, prod, dev []string, specs map[string][]string) {
	for _, n := range prod {
		g.prodRoots = append(g.prodRoots, idx.ids(n)...)
	}
	for _, n := range dev {
		g.devRoots = append(g.devRoots, idx.ids(n)...)
	}
	for n, ss := range specs {
		for _, id := range idx.ids(n) {
			for _, s := range ss {
				g.declare(id, "", s)
			}
		}
	}
}

// poetryGraph reads poetry.lock: every package with its dependencies and
// their ranges. Roots come from pyproject.toml; without it, lock files of
// version 1 still say main or dev per package.
func poetryGraph(path string, read func() ([]byte, error), l *Lockfile) (*graph, error) {
	b, err := read()
	if err != nil {
		return nil, err
	}
	var lock struct {
		Package []struct {
			Name         string         `toml:"name"`
			Version      string         `toml:"version"`
			Category     string         `toml:"category"`
			Groups       []string       `toml:"groups"`
			Dependencies map[string]any `toml:"dependencies"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(b), &lock); err != nil {
		return nil, err
	}
	l.Format = "poetry"
	g, idx := newGraph(), byName{}
	g.rangesKnown = true
	ids := make([]string, len(lock.Package))
	for i, p := range lock.Package {
		ids[i] = pyNodes(g, p.Name, p.Version, idx)
	}
	for i, p := range lock.Package {
		n := g.nodes[ids[i]]
		switch {
		case p.Category == "dev":
			n.scope = Development
		case p.Category == "main":
			n.scope = Production
		}
		for dn, spec := range p.Dependencies {
			rng := ""
			switch v := spec.(type) {
			case string:
				rng = v
			case map[string]any:
				rng, _ = v["version"].(string)
			case []any: // several constraints by marker
				for _, c := range v {
					if m, ok := c.(map[string]any); ok {
						if r, ok := m["version"].(string); ok {
							rng = r
							break
						}
					}
				}
			}
			for _, to := range idx.ids(dn) {
				n.edges = append(n.edges, edge{to: to, rng: rng})
			}
		}
	}
	prod, dev, specs, ok := pyRoots(path)
	if !ok {
		l.Note = "poetry.lock without pyproject.toml: direct dependencies unknown"
	}
	pyAddRoots(g, idx, prod, dev, specs)
	return g, nil
}

// uvGraph reads uv.lock. The project's own packages (editable, virtual or a
// local directory) are the roots: their dependencies are production, their
// dev-dependencies development. Ranges of transitive dependencies are not
// kept.
func uvGraph(read func() ([]byte, error), l *Lockfile) (*graph, error) {
	b, err := read()
	if err != nil {
		return nil, err
	}
	type ref struct {
		Name    string `toml:"name"`
		Version string `toml:"version"`
	}
	// What the project declares, as uv copies it from pyproject.toml.
	type req struct {
		Name      string `toml:"name"`
		Specifier string `toml:"specifier"`
	}
	var lock struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  struct {
				Editable  string `toml:"editable"`
				Virtual   string `toml:"virtual"`
				Directory string `toml:"directory"`
			} `toml:"source"`
			Dependencies    []ref            `toml:"dependencies"`
			Optional        map[string][]ref `toml:"optional-dependencies"`
			DevDependencies map[string][]ref `toml:"dev-dependencies"`
			Metadata        struct {
				RequiresDist []req            `toml:"requires-dist"`
				RequiresDev  map[string][]req `toml:"requires-dev"`
			} `toml:"metadata"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(b), &lock); err != nil {
		return nil, err
	}
	l.Format = "uv"
	g, idx := newGraph(), byName{}
	local := map[int]bool{}
	ids := make([]string, len(lock.Package))
	for i, p := range lock.Package {
		local[i] = p.Source.Editable != "" || p.Source.Virtual != "" || p.Source.Directory != ""
		ids[i] = pyNodes(g, p.Name, p.Version, idx)
		if local[i] {
			g.nodes[ids[i]].skip = true // the project itself
		}
	}
	targets := func(r ref) []string {
		if r.Version != "" {
			return []string{normalizePyPI(r.Name) + "@" + r.Version}
		}
		return idx.ids(r.Name)
	}
	for i, p := range lock.Package {
		n := g.nodes[ids[i]]
		all := slices.Clone(p.Dependencies)
		for _, g := range p.Optional {
			all = append(all, g...)
		}
		for _, r := range all {
			for _, to := range targets(r) {
				if local[i] {
					g.prodRoots = append(g.prodRoots, to)
				} else {
					n.edges = append(n.edges, edge{to: to})
				}
			}
		}
		for _, grp := range p.DevDependencies {
			for _, r := range grp {
				for _, to := range targets(r) {
					if local[i] {
						g.devRoots = append(g.devRoots, to)
					} else {
						n.edges = append(n.edges, edge{to: to})
					}
				}
			}
		}
	}
	// The declared ranges: no specifier is any version.
	for i, p := range lock.Package {
		if !local[i] {
			continue
		}
		all := slices.Clone(p.Metadata.RequiresDist)
		for _, grp := range p.Metadata.RequiresDev {
			all = append(all, grp...)
		}
		for _, r := range all {
			spec := strings.TrimSpace(r.Specifier)
			if spec == "" {
				spec = "*"
			}
			for _, to := range idx.ids(r.Name) {
				g.declare(to, p.Name, spec)
			}
		}
	}
	if len(g.prodRoots)+len(g.devRoots) == 0 {
		l.Note = "uv.lock without the project's own package: direct dependencies unknown"
	}
	return g, nil
}

// pdmGraph reads pdm.lock: each package says which groups need it, which
// is the scope, and lists its dependencies as PEP 508 strings with ranges.
func pdmGraph(path string, read func() ([]byte, error), l *Lockfile) (*graph, error) {
	b, err := read()
	if err != nil {
		return nil, err
	}
	var lock struct {
		Package []struct {
			Name         string   `toml:"name"`
			Version      string   `toml:"version"`
			Groups       []string `toml:"groups"`
			Dependencies []string `toml:"dependencies"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(b), &lock); err != nil {
		return nil, err
	}
	l.Format = "pdm"
	g, idx := newGraph(), byName{}
	g.rangesKnown = true
	ids := make([]string, len(lock.Package))
	for i, p := range lock.Package {
		ids[i] = pyNodes(g, p.Name, p.Version, idx)
		if len(p.Groups) > 0 {
			g.nodes[ids[i]].scope = Development
			if slices.Contains(p.Groups, "default") {
				g.nodes[ids[i]].scope = Production
			}
		}
	}
	for i, p := range lock.Package {
		for _, d := range p.Dependencies {
			name, rng := pep508(d)
			for _, to := range idx.ids(name) {
				g.nodes[ids[i]].edges = append(g.nodes[ids[i]].edges, edge{to: to, rng: rng})
			}
		}
	}
	prod, dev, specs, ok := pyRoots(path)
	if !ok {
		l.Note = "pdm.lock without pyproject.toml: direct dependencies unknown"
	}
	pyAddRoots(g, idx, prod, dev, specs)
	return g, nil
}

// pipfileLock reads Pipfile.lock, which has no graph: default is
// production, what is only in develop is development. Which entries are
// direct is in the Pipfile next to it.
func pipfileLock(path string, read func() ([]byte, error), l *Lockfile) error {
	b, err := read()
	if err != nil {
		return err
	}
	var lock struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return err
	}
	l.Format = "Pipfile.lock"
	var pf struct {
		Packages    map[string]any `toml:"packages"`
		DevPackages map[string]any `toml:"dev-packages"`
	}
	direct := map[string]bool{}
	hasPipfile := false
	if m := readSibling(path, "Pipfile"); m != nil {
		if _, err := toml.Decode(string(m), &pf); err == nil {
			hasPipfile = true
			for n := range pf.Packages {
				direct[normalizePyPI(n)] = true
			}
			for n := range pf.DevPackages {
				direct[normalizePyPI(n)] = true
			}
		}
	}
	if !hasPipfile {
		l.Note = "Pipfile.lock without Pipfile: direct dependencies unknown"
	}
	l.entries = map[string]*Entry{}
	add := func(name, pinned, scope string) {
		version := strings.TrimPrefix(strings.TrimPrefix(pinned, "=="), "=")
		if version == "" {
			return
		}
		e := Entry{Name: name, Version: version, Scope: scope, Relation: Unknown}
		if hasPipfile {
			e.Relation = Transitive
			if direct[normalizePyPI(name)] {
				e.Relation = Direct
			}
		}
		merge(l.entries, key("PyPI", name, version), e)
	}
	for n, d := range lock.Develop {
		if _, inDefault := lock.Default[n]; !inDefault {
			add(n, d.Version, Development)
		}
	}
	for n, d := range lock.Default {
		add(n, d.Version, Production)
	}
	return nil
}
