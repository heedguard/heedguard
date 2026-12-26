// Package depscope classifies every entry of a lockfile on two axes, direct
// or transitive and production or development, by walking the lockfile's own
// dependency graph («Directas, transitivas y de desarrollo»).
// osv-scalibr's dependency groups are not used: they lose the development
// mark in pnpm v9, yarn v1 and bun.
//
// For a transitive entry it also gives the direct dependencies it hangs
// from, the shortest chain to it, and the ranges its dependents declare for
// it, which say whether regenerating the lockfile is enough to fix it.
//
// When the lockfile cannot tell, the entry is production with an unknown
// relation: it never lowers a finding's level on a guess.
package depscope

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/heedguard/heedguard/internal/safeio"
)

// Values of Entry.Relation and Entry.Scope, as in docs/file-formats.md.
const (
	Direct      = "direct"
	Transitive  = "transitive"
	Unknown     = "unknown"
	Production  = "production"
	Development = "development"
)

// Limits on what a lockfile may make the walk do. Past them,
// every entry is production with an unknown relation.
const (
	MaxNodes    = 200_000
	MaxFileSize = 64 << 20
	maxVia      = 20
	maxChain    = 32
)

// Requirement is a package and the range asked of it.
type Requirement struct{ Name, Range string }

// Entry is the classification of one package version in one lockfile.
type Entry struct {
	Name     string
	Version  string
	Relation string // direct, transitive, unknown
	Scope    string // production, development
	// Via lists the direct dependencies a transitive entry hangs from,
	// sorted, at most 20; Chain is the shortest path from one of them,
	// ending in this entry ("a@1.0.0", "b@2.0.0", "this@3.0.0").
	Via   []string
	Chain []string
	// Ranges are the ranges the entry's dependents declare for it, sorted.
	// RangesKnown is false when the format does not keep them (pnpm, uv):
	// then nothing can be said about regenerating the lockfile.
	Ranges      []string
	RangesKnown bool
	// RequiredBy names the installed packages that ask for the entry and
	// the range each asks with, dependencies and peers alike, sorted.
	// With pnpm, only the peers: its lockfile keeps no other
	// ranges.
	RequiredBy []Requirement
	// Pinned are the entry's own dependencies that the project declares
	// too, with its range: they limit where the entry can go.
	Pinned []Requirement
	// Importers are the project root ("") and workspaces (their folder,
	// relative to the lockfile, with forward slashes) that declare a direct
	// entry, and Declared the specs they use, sorted. Empty when the format
	// does not say (Python, Go): then only the root is assumed.
	Importers []string
	Declared  []string
}

// Lockfile is the classification of one file.
type Lockfile struct {
	Path   string
	Format string // "npm v3", "pnpm v9", "yarn v1", "bun", "poetry", …
	// Note says why some or all entries are unknown, when they are.
	Note    string
	entries map[string]*Entry
	eco     string
}

// Lookup returns the entry of name@version. A package the classification
// does not know is production with an unknown relation.
func (l *Lockfile) Lookup(name, version string) Entry {
	if e, ok := l.entries[key(l.eco, name, version)]; ok {
		return *e
	}
	return Entry{Name: name, Version: version, Relation: Unknown, Scope: Production}
}

// Entries returns every classified entry, sorted by name and version.
func (l *Lockfile) Entries() []Entry {
	out := make([]Entry, 0, len(l.entries))
	for _, e := range l.entries {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func key(eco, name, version string) string {
	if eco == "PyPI" {
		name = normalizePyPI(name)
	}
	return name + "@" + version
}

// errParser is a parser that panicked, a bug of ours or of a library.
var errParser = errors.New("the parser failed")

// Classify reads one lockfile. Errors mean the file could not be read or
// parsed; a format this package cannot classify returns a Lockfile whose
// Lookup answers production and unknown for everything.
func Classify(path string) (lock *Lockfile, err error) {
	// A lockfile that breaks a parser costs its own scope, not the scan.
	defer func() {
		if r := recover(); r != nil {
			lock, err = nil, fmt.Errorf("%s: %w: %v", path, errParser, r)
		}
	}()
	base := filepath.Base(path)
	read := func() ([]byte, error) { return readLimited(path) }
	var (
		g *graph
		l = &Lockfile{Path: path}
	)
	switch {
	case base == "package-lock.json" || base == "npm-shrinkwrap.json":
		l.eco = "npm"
		g, err = npmGraph(path, read, l)
	case base == "pnpm-lock.yaml":
		l.eco = "npm"
		g, err = pnpmGraph(read, l)
	case base == "yarn.lock":
		l.eco = "npm"
		g, err = yarnGraph(path, read, l)
	case base == "bun.lock":
		l.eco = "npm"
		g, err = bunGraph(read, l)
	case base == "poetry.lock":
		l.eco = "PyPI"
		g, err = poetryGraph(path, read, l)
	case base == "uv.lock":
		l.eco = "PyPI"
		g, err = uvGraph(read, l)
	case base == "pdm.lock":
		l.eco = "PyPI"
		g, err = pdmGraph(path, read, l)
	case base == "Pipfile.lock":
		l.eco = "PyPI"
		err = pipfileLock(path, read, l)
	case base == "go.mod":
		l.eco = "Go"
		err = goMod(path, read, l)
	case base == "Cargo.lock":
		l.eco = "crates.io"
		g, err = cargoGraph(path, read, l)
	case base == "Gemfile.lock" || base == "gems.locked":
		l.eco = "RubyGems"
		g, err = bundlerGraph(path, read, l)
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		l.eco, l.Format = "PyPI", "requirements"
		l.Note = "a flat list: neither direct nor development can be told"
	default:
		return nil, fmt.Errorf("%s: not a lockfile", base)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if l.entries == nil {
		l.entries = map[string]*Entry{}
	}
	if g != nil {
		if len(g.nodes) > MaxNodes {
			l.Note = fmt.Sprintf("over %d entries: not classified", MaxNodes)
			return l, nil
		}
		g.classify(l)
	}
	return l, nil
}

func readLimited(path string) ([]byte, error) {
	return safeio.ReadFile(path, MaxFileSize)
}

// readSibling reads a manifest next to the lockfile; a missing one is nil.
func readSibling(lockfile, name string) []byte {
	b, err := readLimited(filepath.Join(filepath.Dir(lockfile), name))
	if err != nil {
		return nil
	}
	return b
}

func normalizePyPI(name string) string {
	var b strings.Builder
	sep := false
	for _, c := range strings.ToLower(name) {
		if c == '-' || c == '_' || c == '.' {
			sep = true
			continue
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		b.WriteRune(c)
	}
	return b.String()
}
