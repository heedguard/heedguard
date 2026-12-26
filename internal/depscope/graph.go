package depscope

import (
	"cmp"
	"slices"
	"sort"
)

// graph is a lockfile's dependency graph. Node IDs are format-specific
// (an npm install path, "name@version"…); edges are resolved to node IDs.
type graph struct {
	nodes map[string]*node
	// Roots are the nodes the project declares: the root package and every
	// workspace. A node in both lists is production.
	prodRoots, devRoots []string
	rangesKnown         bool
	// pins fills Entry.Pinned: only for managers with one version of each
	// package, where a declared range can hold others back.
	pins bool
	// decls are the declarations of direct dependencies by importer (the
	// root package or a workspace), when the format names them.
	decls map[string][]decl
}

type decl struct{ importer, spec string }

// declare records that importer declares node to with spec.
func (g *graph) declare(to, importer, spec string) {
	if g.decls == nil {
		g.decls = map[string][]decl{}
	}
	g.decls[to] = append(g.decls[to], decl{importer, spec})
}

type node struct {
	name, version string
	edges         []edge
	// scope, when the lockfile states it (npm v2/v3 dev flags), wins over
	// reachability.
	scope string
	// skip marks nodes that are not packages (workspace links).
	skip bool
}

type edge struct {
	to  string // node ID; "" when it does not resolve inside the lockfile
	rng string // declared range, when the format keeps it
	// peerOnly marks an edge that only carries a peer's range, where the
	// format keeps no other (pnpm): it is not one of Ranges, which would
	// read as all of them.
	peerOnly bool
}

func newGraph() *graph { return &graph{nodes: map[string]*node{}} }

func (g *graph) add(id, name, version string) *node {
	n := g.nodes[id]
	if n == nil {
		n = &node{name: name, version: version}
		g.nodes[id] = n
	}
	return n
}

// classify walks the graph from the roots and fills l.entries.
func (g *graph) classify(l *Lockfile) {
	direct := map[string]bool{}
	for _, r := range g.prodRoots {
		direct[r] = true
	}
	for _, r := range g.devRoots {
		direct[r] = true
	}
	prod, dev := g.reach(g.prodRoots), g.reach(g.devRoots)

	// For each direct root, what it reaches: gives Via. Roots with the same
	// name go in one walk, and a walk stops at a node whose list is full, as
	// everything below it has a full one too: so a node is walked at most
	// maxVia times, whatever the lockfile declares.
	via := map[string][]string{}
	roots := make([]string, 0, len(direct))
	for r := range direct {
		roots = append(roots, r)
	}
	sort.Strings(roots)
	var labels []string
	byLabel := map[string][]string{}
	for _, r := range roots {
		if rn := g.nodes[r]; rn != nil {
			if byLabel[rn.name] == nil {
				labels = append(labels, rn.name)
			}
			byLabel[rn.name] = append(byLabel[rn.name], r)
		}
	}
	full := func(id string) bool { return len(via[id]) >= maxVia }
	for _, label := range labels {
		// A root is direct, which has no Via: its own name in it is unused.
		for id := range g.reachUnless(byLabel[label], full) {
			via[id] = append(via[id], label)
		}
	}
	// A production entry is shown the chain that makes it production: chains
	// from production roots first, development roots only for what is left.
	chains := g.shortestChains(sortedUnique(g.prodRoots))
	for id, c := range g.shortestChains(sortedUnique(g.devRoots)) {
		if _, ok := chains[id]; !ok && !prod[id] {
			chains[id] = c
		}
	}

	ranges, requiredBy := map[string][]string{}, map[string][]Requirement{}
	for _, n := range g.nodes {
		for _, e := range n.edges {
			if e.to == "" || e.rng == "" {
				continue
			}
			if !e.peerOnly && !slices.Contains(ranges[e.to], e.rng) {
				ranges[e.to] = append(ranges[e.to], e.rng)
			}
			if r := (Requirement{n.name, e.rng}); n.name != "" && !n.skip && !slices.Contains(requiredBy[e.to], r) {
				requiredBy[e.to] = append(requiredBy[e.to], r)
			}
		}
	}

	if l.entries == nil {
		l.entries = map[string]*Entry{}
	}
	for id, n := range g.nodes {
		if n.skip || n.name == "" || n.version == "" {
			continue
		}
		e := Entry{Name: n.name, Version: n.version, RangesKnown: g.rangesKnown}
		switch {
		case direct[id]:
			e.Relation = Direct
		case prod[id] || dev[id]:
			e.Relation = Transitive
		default:
			e.Relation = Unknown // not reachable from any root
		}
		switch {
		case n.scope != "":
			e.Scope = n.scope
		case prod[id] || e.Relation == Unknown:
			e.Scope = Production
		default:
			e.Scope = Development
		}
		if e.Relation == Transitive {
			e.Via = slices.Clone(via[id])
			sort.Strings(e.Via)
			e.Chain = chains[id]
		}
		e.Ranges = slices.Clone(ranges[id])
		sort.Strings(e.Ranges)
		e.RequiredBy = slices.Clone(requiredBy[id])
		sortRequirements(e.RequiredBy)
		for _, d := range g.decls[id] {
			if !slices.Contains(e.Importers, d.importer) {
				e.Importers = append(e.Importers, d.importer)
			}
			if d.spec != "" && !slices.Contains(e.Declared, d.spec) {
				e.Declared = append(e.Declared, d.spec)
			}
		}
		sort.Strings(e.Importers)
		sort.Strings(e.Declared)
		for _, x := range n.edges {
			if !g.pins {
				break
			}
			for _, d := range g.decls[x.to] {
				if r := (Requirement{g.nodes[x.to].name, d.spec}); d.spec != "" && !slices.Contains(e.Pinned, r) {
					e.Pinned = append(e.Pinned, r)
				}
			}
		}
		sortRequirements(e.Pinned)
		merge(l.entries, key(l.eco, n.name, n.version), e)
	}
}

func sortRequirements(rs []Requirement) {
	slices.SortFunc(rs, func(a, b Requirement) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Range, b.Range))
	})
}

// merge folds another location of the same name@version in one lockfile:
// direct wins over transitive, production over development, and unknown
// over both (an unclassified location never lowers a level).
func merge(m map[string]*Entry, k string, e Entry) {
	old, ok := m[k]
	if !ok {
		m[k] = &e
		return
	}
	switch {
	case old.Relation == Unknown || e.Relation == Unknown:
		old.Relation = Unknown
	case old.Relation == Direct || e.Relation == Direct:
		old.Relation = Direct
	}
	if e.Scope == Production {
		old.Scope = Production
	}
	for _, v := range e.Via {
		if !slices.Contains(old.Via, v) && len(old.Via) < maxVia {
			old.Via = append(old.Via, v)
		}
	}
	sort.Strings(old.Via)
	if len(e.Chain) > 0 && (len(old.Chain) == 0 || len(e.Chain) < len(old.Chain)) {
		old.Chain = e.Chain
	}
	for _, r := range e.Ranges {
		if !slices.Contains(old.Ranges, r) {
			old.Ranges = append(old.Ranges, r)
		}
	}
	sort.Strings(old.Ranges)
	for _, v := range e.Importers {
		if !slices.Contains(old.Importers, v) {
			old.Importers = append(old.Importers, v)
		}
	}
	sort.Strings(old.Importers)
	for _, v := range e.Declared {
		if !slices.Contains(old.Declared, v) {
			old.Declared = append(old.Declared, v)
		}
	}
	sort.Strings(old.Declared)
	for _, r := range e.Pinned {
		if !slices.Contains(old.Pinned, r) {
			old.Pinned = append(old.Pinned, r)
		}
	}
	sortRequirements(old.Pinned)
	for _, r := range e.RequiredBy {
		if !slices.Contains(old.RequiredBy, r) {
			old.RequiredBy = append(old.RequiredBy, r)
		}
	}
	sortRequirements(old.RequiredBy)
	if old.Relation != Transitive {
		old.Via, old.Chain = nil, nil
	}
}

// reach returns every node reachable from roots. It tolerates cycles.
func (g *graph) reach(roots []string) map[string]bool {
	return g.reachUnless(roots, func(string) bool { return false })
}

// reachUnless is reach without the nodes stop says, nor what only they reach.
func (g *graph) reachUnless(roots []string, stop func(string) bool) map[string]bool {
	seen := map[string]bool{}
	stack := slices.Clone(roots)
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[id] || g.nodes[id] == nil || stop(id) {
			continue
		}
		seen[id] = true
		for _, e := range g.nodes[id].edges {
			if e.to != "" && !seen[e.to] {
				stack = append(stack, e.to)
			}
		}
	}
	return seen
}

// shortestChains runs one BFS from every root at once and returns, for
// each node, the shortest chain of name@version from a root to it.
func (g *graph) shortestChains(roots []string) map[string][]string {
	parent := map[string]string{}
	seen := map[string]bool{}
	queue := []string{}
	for _, r := range roots {
		if g.nodes[r] != nil && !seen[r] {
			seen[r] = true
			queue = append(queue, r)
		}
	}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, e := range g.nodes[id].edges {
			if e.to == "" || seen[e.to] || g.nodes[e.to] == nil {
				continue
			}
			seen[e.to] = true
			parent[e.to] = id
			queue = append(queue, e.to)
		}
	}
	out := map[string][]string{}
	for id := range parent {
		var chain []string
		for cur, ok := id, true; ok && len(chain) < maxChain; cur, ok = parent[cur] {
			n := g.nodes[cur]
			chain = append(chain, n.name+"@"+n.version)
			if _, has := parent[cur]; !has {
				break
			}
		}
		slices.Reverse(chain)
		out[id] = chain
	}
	return out
}

func sortedUnique(ids []string) []string {
	out := slices.Clone(ids)
	sort.Strings(out)
	return slices.Compact(out)
}
