package inventory

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/depscope"
)

// DocOptions is what the inventory document takes besides the collectors'
// result.
type DocOptions struct {
	EngineVersion string
	Now           time.Time
	Host          contract.Host
}

// Document turns a result into the inventory document (docs/file-formats.md,
// "Inventory document"). A package found at several places with the same
// version and the same relation is one entry with several locations. The
// relation and scope of lockfile entries come from depscope; those of
// Homebrew and global npm packages from installed_on_request and depth.
func Document(r *Result, o DocOptions) contract.Inventory {
	doc := contract.Inventory{
		Header:        contract.Header{Kind: contract.KindInventory, SchemaVersion: contract.Versions[contract.KindInventory]},
		EngineVersion: o.EngineVersion,
		CollectedAt:   o.Now.UTC().Truncate(time.Second),
		Host:          o.Host,
		Roots:         []contract.InventoryRoot{},
		Packages:      []contract.InventoryPackage{},
		Rejected:      []contract.Rejected{},
		NotVerifiable: []contract.NotVerifiable{},
		Errors:        slices.Clone(r.Errors),
	}
	for _, rt := range r.Roots {
		doc.Roots = append(doc.Roots, contract.InventoryRoot{Source: rt.Source, Path: rt.Path, Note: rt.Note})
	}
	for _, rj := range r.Rejected {
		doc.Rejected = append(doc.Rejected, contract.Rejected{Source: rj.Source, Location: rj.Location, Reason: rj.Reason})
	}

	scopes := map[string]*depscope.Lockfile{}
	classify := func(path string) *depscope.Lockfile {
		l, ok := scopes[path]
		if !ok {
			var err error
			if l, err = depscope.Classify(path); err != nil {
				doc.Errors = append(doc.Errors, fmt.Sprintf("dependency scope of %s: %v", path, err))
			}
			scopes[path] = l
		}
		return l
	}

	// The key is every field but the locations.
	type key struct{ eco, name, version, source, relation, scope, manager, tap, title, kind string }
	byKey := map[key]*contract.InventoryPackage{}
	var order []key
	for _, p := range r.Packages {
		k := contract.InventoryPackage{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Source: p.Source,
			Manager: p.Manager, Tap: p.Tap, Title: p.Title, AppKind: p.Kind}
		switch {
		case isLockfileSource(p.Source):
			if l := classify(p.Location); l != nil {
				e := l.Lookup(p.Name, p.Version)
				k.Relation, k.Scope = e.Relation, e.Scope
			}
		case p.Direct != nil && *p.Direct:
			k.Relation = depscope.Direct
		case p.Direct != nil:
			k.Relation = depscope.Transitive
		}
		kk := key{k.Ecosystem, k.Name, k.Version, k.Source, k.Relation, k.Scope, k.Manager, k.Tap, k.Title, k.AppKind}
		e, ok := byKey[kk]
		if !ok {
			e = &k
			byKey[kk] = e
			order = append(order, kk)
		}
		e.Locations = append(e.Locations, p.Location)
	}
	for _, k := range order {
		e := byKey[k]
		sort.Strings(e.Locations)
		e.Locations = slices.Compact(e.Locations)
		doc.Packages = append(doc.Packages, *e)
	}
	sort.SliceStable(doc.Packages, func(i, j int) bool {
		a, b := doc.Packages[i], doc.Packages[j]
		for _, c := range [][2]string{{a.Ecosystem, b.Ecosystem}, {a.Name, b.Name}, {a.Version, b.Version}, {a.Source, b.Source}, {a.Relation, b.Relation}, {a.Scope, b.Scope}} {
			if c[0] != c[1] {
				return c[0] < c[1]
			}
		}
		return a.Locations[0] < b.Locations[0]
	})
	return doc
}

// isLockfileSource reports whether a package came from a lockfile or go.mod,
// whose entries depscope classifies.
func isLockfileSource(source string) bool {
	return strings.HasSuffix(source, "lockfile") || source == "go-mod"
}

// HostInfo describes the machine: its name, operating system and
// architecture. What it cannot read is left empty.
func HostInfo() contract.Host {
	h := contract.Host{Arch: runtime.GOARCH}
	if n, err := os.Hostname(); err == nil && CheckText(n) {
		h.Name = n
	}
	switch runtime.GOOS {
	case "darwin":
		h.OS.Name = "macOS"
		if m, err := readPlistStrings("/System/Library/CoreServices/SystemVersion.plist"); err == nil && CheckText(m["ProductVersion"]) {
			h.OS.Version = m["ProductVersion"]
		}
	case "linux":
		h.OS.Name, h.OS.Version = osRelease("/etc/os-release")
		if h.OS.Name == "" {
			h.OS.Name = "Linux"
		}
	default:
		h.OS.Name = runtime.GOOS
	}
	return h
}

// osRelease reads NAME and VERSION_ID from an os-release file.
func osRelease(path string) (name, version string) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return "", ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		if !CheckText(v) {
			continue
		}
		switch k {
		case "NAME":
			name = v
		case "VERSION_ID":
			version = v
		}
	}
	return name, version
}

// CheckText accepts a short line of printable text: what the document may
// carry from files it does not control.
func CheckText(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xa0) || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069) {
			return false
		}
	}
	return true
}
