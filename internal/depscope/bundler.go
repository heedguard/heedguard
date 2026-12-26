package depscope

import (
	"regexp"
	"slices"
	"strings"
)

// bundlerGraph reads Gemfile.lock. Its specs list each gem with the
// requirements of its dependencies, and DEPENDENCIES the gems the Gemfile
// declares, with theirs. Development and test groups are only in the
// Gemfile, which is Ruby: it is read with patterns, never run, and a gem it
// does not clearly put in a development or test group stays production.
func bundlerGraph(path string, read func() ([]byte, error), l *Lockfile) (*graph, error) {
	b, err := read()
	if err != nil {
		return nil, err
	}
	l.Format = "bundler"
	g := newGraph()
	g.rangesKnown, g.pins = true, true
	byName := map[string][]string{}
	type pending struct {
		from, name, rng string
	}
	var deps []pending
	section, cur := "", ""
	declared := map[string]string{} // DEPENDENCIES: name -> requirement
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if line[0] != ' ' {
			section, cur = line, ""
			continue
		}
		switch section {
		case "GEM", "GIT", "PATH", "PLUGIN SOURCE":
			if m := lockSpecRe.FindStringSubmatch(line); m != nil {
				name, version := m[1], m[2]
				cur = name + "@" + version
				g.add(cur, name, version)
				if !slices.Contains(byName[name], cur) {
					byName[name] = append(byName[name], cur)
				}
			} else if m := lockDepRe.FindStringSubmatch(line); m != nil && cur != "" {
				deps = append(deps, pending{cur, m[1], requirement(m[2])})
			}
		case "DEPENDENCIES":
			if m := lockDeclRe.FindStringSubmatch(line); m != nil {
				declared[m[1]] = requirement(m[2])
			}
		}
	}
	link := func(name string) []string { return byName[name] }
	for _, d := range deps {
		n := g.nodes[d.from]
		targets := link(d.name)
		if len(targets) == 0 {
			n.edges = append(n.edges, edge{rng: d.rng})
		}
		for _, t := range targets {
			n.edges = append(n.edges, edge{to: t, rng: d.rng})
		}
	}

	dev, ok := gemfileDevGems(path)
	if !ok {
		l.Note = "Gemfile.lock without Gemfile: development groups unknown"
	}
	for name, rng := range declared {
		for _, id := range link(name) {
			if dev[name] {
				g.devRoots = append(g.devRoots, id)
			} else {
				g.prodRoots = append(g.prodRoots, id)
			}
			g.declare(id, "", rng)
		}
	}
	return g, nil
}

var (
	// "    rack (2.2.8)" or "    nokogiri (1.15.4-x86_64-darwin)": the
	// platform is cut, as osv-scalibr cuts it.
	lockSpecRe = regexp.MustCompile(`^    ([^ (!]+) \(([^-) ]+)(?:-[^)]*)?\)$`)
	// "      rack (>= 2.2.4, < 4)" or "      racc"
	lockDepRe = regexp.MustCompile(`^      ([^ (!]+)(?: \(([^)]*)\))?$`)
	// "  rails (~> 7.0)", "  rspec-rails", "  mygem!"
	lockDeclRe = regexp.MustCompile(`^  ([^ (!]+)!?(?: \(([^)]*)\))?!?$`)
)

// requirement is a Gemfile.lock requirement, ">= 0" when none is given.
func requirement(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ">= 0"
	}
	return s
}

var (
	gemLineRe   = regexp.MustCompile(`^gem\s*\(?\s*['"]([^'"]+)['"](.*)$`)
	groupOpenRe = regexp.MustCompile(`^group\s*\(?(.*?)\)?\s+do(\s*\|[^|]*\|)?$`)
	symbolRe    = regexp.MustCompile(`:([A-Za-z_]+)|['"]([A-Za-z_]+)['"]`)
	inlineGrpRe = regexp.MustCompile(`(?:\bgroups?:|:groups?\s*=>)\s*(\[[^\]]*\]|:[A-Za-z_]+|['"][A-Za-z_]+['"])`)
	// Lines that open a block closed by "end".
	blockOpenRe = regexp.MustCompile(`(\bdo(\s*\|[^|]*\|)?$)|^(if|unless|case|while|until|begin|def|class|module)\b`)
)

// gemfileDevGems returns the gems the Gemfile next to the lockfile puts
// only in development or test groups (Gemfile or gems.rb).
func gemfileDevGems(lockfile string) (map[string]bool, bool) {
	b := readSibling(lockfile, "Gemfile")
	if b == nil {
		b = readSibling(lockfile, "gems.rb")
	}
	if b == nil {
		return nil, false
	}
	devOnly := func(groups []string) bool {
		if len(groups) == 0 {
			return false
		}
		for _, g := range groups {
			if g != "development" && g != "test" {
				return false
			}
		}
		return true
	}
	symbols := func(s string) []string {
		var out []string
		for _, m := range symbolRe.FindAllStringSubmatch(s, -1) {
			out = append(out, m[1]+m[2])
		}
		return out
	}
	// Each open block: the groups it adds, nil when it is not a group.
	var stack [][]string
	dev, prod := map[string]bool{}, map[string]bool{}
	for _, raw := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, " #"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "end" || strings.HasPrefix(line, "end ") || strings.HasPrefix(line, "end.") {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if m := groupOpenRe.FindStringSubmatch(line); m != nil {
			stack = append(stack, symbols(m[1]))
			continue
		}
		if m := gemLineRe.FindStringSubmatch(line); m != nil {
			var groups []string
			for _, s := range stack {
				groups = append(groups, s...)
			}
			if gm := inlineGrpRe.FindStringSubmatch(m[2]); gm != nil {
				groups = append(groups, symbols(gm[1])...)
			}
			if devOnly(groups) {
				dev[m[1]] = true
			} else {
				prod[m[1]] = true
			}
			continue
		}
		if blockOpenRe.MatchString(line) {
			stack = append(stack, nil)
		}
	}
	out := map[string]bool{}
	for g := range dev {
		if !prod[g] {
			out[g] = true
		}
	}
	return out, true
}
