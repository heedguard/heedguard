package depscope

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"

	"github.com/tidwall/jsonc"
)

// yarnGraph reads yarn.lock v1. Each block lists the selectors
// ("name@range") it satisfies, its version and its dependencies with their
// ranges. Which dependencies are direct, and which are dev, is only in the
// package.json next to it. Yarn berry (v2+) is not classified.
func yarnGraph(path string, read func() ([]byte, error), l *Lockfile) (*graph, error) {
	b, err := read()
	if err != nil {
		return nil, err
	}
	l.Format = "yarn v1"
	if bytes.Contains(b, []byte("\n__metadata:")) {
		l.Format, l.Note = "yarn berry", "yarn v2 and later are not classified"
		return nil, nil
	}
	g := newGraph()
	g.rangesKnown = true
	selector := map[string]string{} // "name@range" -> node ID
	type dep struct{ name, rng string }
	type block struct {
		id   string
		deps []dep
	}
	var blocks []block
	var cur, curVersion string
	var curSelectors []string
	var curDeps []dep
	inDeps := false
	finish := func() {
		if cur != "" && curVersion != "" {
			id := cur + "@" + curVersion
			g.add(id, cur, curVersion)
			for _, s := range curSelectors {
				selector[s] = id
			}
			blocks = append(blocks, block{id, curDeps})
		}
		cur, curVersion, curSelectors, curDeps, inDeps = "", "", nil, nil, false
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case !strings.HasPrefix(line, " "):
			finish()
			for _, s := range strings.Split(strings.TrimSuffix(line, ":"), ",") {
				s = strings.Trim(strings.TrimSpace(s), `"`)
				curSelectors = append(curSelectors, s)
				if cur == "" {
					cur = yarnName(s)
				}
			}
		case strings.HasPrefix(line, "  version "):
			curVersion = strings.Trim(strings.TrimPrefix(line, "  version "), `"`)
		case line == "  dependencies:" || line == "  optionalDependencies:" || line == "  peerDependencies:":
			inDeps = true
		case strings.HasPrefix(line, "    ") && inDeps:
			f := strings.SplitN(strings.TrimSpace(line), " ", 2)
			if len(f) == 2 {
				curDeps = append(curDeps, dep{strings.Trim(f[0], `"`), strings.Trim(f[1], `"`)})
			}
		case strings.HasPrefix(line, "  "):
			inDeps = false
		}
	}
	finish()
	for _, bl := range blocks {
		n := g.nodes[bl.id]
		for _, d := range bl.deps {
			n.edges = append(n.edges, edge{to: selector[d.name+"@"+d.rng], rng: d.rng})
		}
	}
	var man npmManifest
	if m := readSibling(path, "package.json"); m == nil || json.Unmarshal(m, &man) != nil {
		l.Note = "yarn v1 without package.json: direct and development unknown"
		return g, nil
	}
	for _, m := range []map[string]string{man.Dependencies, man.OptionalDependencies, man.PeerDependencies} {
		for n, r := range m {
			if id := selector[n+"@"+r]; id != "" {
				g.prodRoots = append(g.prodRoots, id)
				g.declare(id, "", r)
			}
		}
	}
	for n, r := range man.DevDependencies {
		if id := selector[n+"@"+r]; id != "" {
			g.devRoots = append(g.devRoots, id)
			g.declare(id, "", r)
		}
	}
	if len(man.Dependencies)+len(man.DevDependencies) > 0 && len(g.prodRoots)+len(g.devRoots) == 0 {
		l.Note = "package.json does not match yarn.lock (workspaces?): direct and development unknown"
	}
	return g, nil
}

// yarnName takes the name out of a selector: "@scope/name@^1.0.0" or
// "name@npm:other@^1".
func yarnName(sel string) string {
	if sel == "" {
		return ""
	}
	if i := strings.Index(sel[1:], "@"); i >= 0 {
		return sel[:i+1]
	}
	return sel
}

// bunGraph reads bun.lock (JSON with trailing commas). Packages are keyed by
// their install path ("a" or "a/b" when not hoisted); each value is
// ["name@version", registry, {dependencies…}, integrity].
func bunGraph(read func() ([]byte, error), l *Lockfile) (*graph, error) {
	b, err := read()
	if err != nil {
		return nil, err
	}
	var lock struct {
		LockfileVersion int                          `json:"lockfileVersion"`
		Workspaces      map[string]npmManifest       `json:"workspaces"`
		Packages        map[string][]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(jsonc.ToJSON(b), &lock); err != nil {
		return nil, err
	}
	l.Format = "bun"
	g := newGraph()
	g.rangesKnown = true
	type info struct{ deps []map[string]string }
	infos := map[string]info{}
	for k, v := range lock.Packages {
		if len(v) == 0 {
			continue
		}
		var spec string
		if json.Unmarshal(v[0], &spec) != nil {
			continue
		}
		name, version := pnpmSplit(spec)
		if strings.HasPrefix(version, "workspace:") || strings.HasPrefix(version, "link:") || strings.HasPrefix(version, "file:") {
			continue
		}
		g.add(k, name, version)
		var meta npmManifest
		if len(v) > 2 {
			json.Unmarshal(v[2], &meta)
		}
		infos[k] = info{[]map[string]string{meta.Dependencies, meta.OptionalDependencies, meta.PeerDependencies}}
	}
	resolve := func(from, name string) string {
		// As deep as npmResolve: each step reads the whole path again.
		for dir, n := from, 0; n < 256; n++ {
			cand := name
			if dir != "" {
				cand = dir + "/" + name
			}
			if _, ok := g.nodes[cand]; ok {
				return cand
			}
			if dir == "" {
				return ""
			}
			// Parents of "a/b" are "a" then the root; scoped names have a slash.
			dir = bunParent(dir)
		}
		return ""
	}
	for k, in := range infos {
		for _, deps := range in.deps {
			for name, rng := range deps {
				g.nodes[k].edges = append(g.nodes[k].edges, edge{to: resolve(k, name), rng: rng})
			}
		}
	}
	for wsk, ws := range lock.Workspaces {
		for _, deps := range []map[string]string{ws.Dependencies, ws.OptionalDependencies, ws.PeerDependencies} {
			for name, spec := range deps {
				if to := resolve("", name); to != "" {
					g.prodRoots = append(g.prodRoots, to)
					g.declare(to, wsk, spec)
				}
			}
		}
		for name, spec := range ws.DevDependencies {
			if to := resolve("", name); to != "" {
				g.devRoots = append(g.devRoots, to)
				g.declare(to, wsk, spec)
			}
		}
	}
	return g, nil
}

// bunParent drops the last package of an install path: "a/@s/b" -> "a",
// "@s/a/b" -> "@s/a", "a" -> "".
func bunParent(p string) string {
	parts := strings.Split(p, "/")
	// Group "@scope/name" into one element.
	var names []string
	for i := 0; i < len(parts); i++ {
		if strings.HasPrefix(parts[i], "@") && i+1 < len(parts) {
			names = append(names, parts[i]+"/"+parts[i+1])
			i++
		} else {
			names = append(names, parts[i])
		}
	}
	if len(names) <= 1 {
		return ""
	}
	return strings.Join(names[:len(names)-1], "/")
}
