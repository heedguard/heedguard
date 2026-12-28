package depscope

import (
	"bytes"
	"strings"

	"gopkg.in/yaml.v3"
)

type pnpmDep struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

type pnpmImporter struct {
	Dependencies         map[string]pnpmDep `yaml:"dependencies"`
	DevDependencies      map[string]pnpmDep `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmDep `yaml:"optionalDependencies"`
}

type pnpmNode struct {
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
	PeerDependencies     map[string]string `yaml:"peerDependencies"`
	Dev                  *bool             `yaml:"dev"`
}

// pnpmGraph reads pnpm-lock.yaml v6 to v9. The lockfile resolves every
// dependency to a version but does not keep the ranges of transitive ones,
// so "regenerating is enough" cannot be decided.
func pnpmGraph(read func() ([]byte, error), l *Lockfile) (*graph, error) {
	b, err := read()
	if err != nil {
		return nil, err
	}
	var lock struct {
		LockfileVersion string                  `yaml:"lockfileVersion"`
		Importers       map[string]pnpmImporter `yaml:"importers"`
		pnpmImporter    `yaml:",inline"`
		Packages        map[string]pnpmNode `yaml:"packages"`
		Snapshots       map[string]pnpmNode `yaml:"snapshots"`
	}
	if err := yaml.Unmarshal(b, &lock); err != nil {
		return nil, err
	}
	l.Format = "pnpm v" + lock.LockfileVersion
	major := strings.SplitN(lock.LockfileVersion, ".", 2)[0]
	if major != "6" && major != "7" && major != "8" && major != "9" {
		l.Note = "pnpm lockfile older than v6: not classified"
		return nil, nil
	}
	nodes := lock.Snapshots
	v9 := major == "9"
	if !v9 {
		// v6 to v8 key packages as "/name@version(peers)" and mark dev.
		nodes = map[string]pnpmNode{}
		for k, n := range lock.Packages {
			nodes[strings.TrimPrefix(k, "/")] = n
		}
	}
	importers := lock.Importers
	if len(importers) == 0 {
		importers = map[string]pnpmImporter{".": lock.pnpmImporter}
	}

	g := newGraph()
	for k, n := range nodes {
		name, version := pnpmSplit(k)
		nd := g.add(k, name, version)
		if !v9 && n.Dev != nil {
			// v6 to v8: dev is false for production, true for dev only,
			// and absent when both reach it.
			nd.scope = Production
			if *n.Dev {
				nd.scope = Development
			}
		}
	}
	id := func(name, version string) string {
		if strings.HasPrefix(version, "link:") || strings.HasPrefix(version, "file:") {
			return ""
		}
		// An alias resolves to "real-name@version".
		if i := strings.LastIndex(version, "@"); i > 0 && !isDigit(version[0]) {
			return version
		}
		k := name + "@" + version
		if _, ok := g.nodes[k]; ok {
			return k
		}
		return ""
	}
	for k, n := range nodes {
		nd := g.nodes[k]
		for _, deps := range []map[string]string{n.Dependencies, n.OptionalDependencies} {
			for name, v := range deps {
				nd.edges = append(nd.edges, edge{to: id(name, v)})
			}
		}
		// The ranges of its peers: in v9 under packages, keyed
		// without the peers in parentheses; the peer resolves to the
		// version among its dependencies.
		peers := n.PeerDependencies
		if v9 {
			base := k
			if i := strings.Index(k, "("); i > 0 {
				base = k[:i]
			}
			peers = lock.Packages[base].PeerDependencies
		}
		for name, rng := range peers {
			if v, ok := n.Dependencies[name]; ok {
				if to := id(name, v); to != "" {
					nd.edges = append(nd.edges, edge{to: to, rng: rng, peerOnly: true})
				}
			}
		}
	}
	for imk, im := range importers {
		if imk == "." {
			imk = ""
		}
		for _, deps := range []map[string]pnpmDep{im.Dependencies, im.OptionalDependencies} {
			for name, d := range deps {
				if to := id(name, d.Version); to != "" {
					g.prodRoots = append(g.prodRoots, to)
					g.declare(to, imk, d.Specifier)
				}
			}
		}
		for name, d := range im.DevDependencies {
			if to := id(name, d.Version); to != "" {
				g.devRoots = append(g.devRoots, to)
				g.declare(to, imk, d.Specifier)
			}
		}
	}
	return g, nil
}

// PNPMBuilds returns the packages, as name@version, that a pnpm-lock.yaml
// before version 9 marks as having something to run when they are installed.
// Version 9 no longer says.
func PNPMBuilds(file string) map[string]bool {
	b, err := readLimited(file)
	if err != nil || !bytes.Contains(b, []byte("requiresBuild: true")) {
		return nil
	}
	var lock struct {
		Packages map[string]struct {
			RequiresBuild bool `yaml:"requiresBuild"`
		} `yaml:"packages"`
	}
	if yaml.Unmarshal(b, &lock) != nil {
		return nil
	}
	out := map[string]bool{}
	for k, p := range lock.Packages {
		if name, version := pnpmSplit(strings.TrimPrefix(k, "/")); p.RequiresBuild {
			out[name+"@"+version] = true
		}
	}
	return out
}

// pnpmSplit turns "@scope/name@1.2.3(peer@4.0.0)" into its name and version.
func pnpmSplit(k string) (name, version string) {
	if i := strings.Index(k, "("); i >= 0 {
		k = k[:i]
	}
	if i := strings.LastIndex(k, "@"); i > 0 {
		return k[:i], k[i+1:]
	}
	return k, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
