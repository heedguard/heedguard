package scan

// Servers: each configured server is read over SSH,
// its packages become the input's, under the server's alias, and are
// matched in the release ecosystem of its distribution.

import (
	"context"
	"fmt"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/progress"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/depscope"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/remote"
)

// ServerScan is what a scan got from one server.
type ServerScan struct {
	ID        string    `json:"id"` // the alias
	ScannedAt time.Time `json:"scanned_at"`
	Status    string    `json:"status"` // ok, partial, unreachable, skipped
	Error     string    `json:"error,omitempty"`
	ErrorCode string    `json:"error_code,omitempty"` // contract.MachineScanned.ErrorCode
	// Ecosystem is where its packages are matched: Debian:13,
	// Ubuntu:noble…, or Linux:<id> for a distribution without a source.
	Ecosystem string `json:"ecosystem,omitempty"`
	Distro    string `json:"distro,omitempty"`
	Packages  int    `json:"packages"` // installed, as the server lists them
	Entries   int    `json:"entries"`  // in the input: one per matched name
	Rejected  int    `json:"rejected,omitempty"`
	// Unattributed are its non-local listeners no package could be tied
	// to ("tcp 80"); ExposureUnread, that its listeners could not be read.
	Unattributed   []string `json:"unattributed,omitempty"`
	ExposureUnread bool     `json:"exposure_unread,omitempty"`
	// Posture are its rules' results.
	Posture []inventory.Check `json:"posture,omitempty"`
}

// ReadServer reads one server's inventory; tests replace it.
var ReadServer = remote.Inventory

// bySource are the distributions whose advisories name the source
// package (Debian's and Alpine's in OSV); the others name the binary one
// (Ubuntu's OVAL, Rocky's and Alma's in OSV).
var bySource = map[string]bool{"Debian": true, "Alpine": true}

// CollectServers reads the servers, at most 8 at once, and adds them to
// the input. A server that cannot be read is listed with its status and
// adds no packages: its findings are carried over (findings.Advance).
func (in *Input) CollectServers(ctx context.Context, aliases []string, now func() time.Time) {
	type out struct {
		s    ServerScan
		pkgs []Package
	}
	res := make([]out, len(aliases))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, a := range aliases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, d, err := ReadServer(ctx, a)
			defer progress.Step()
			s := ServerScan{ID: a, ScannedAt: now().UTC(), Status: "ok"}
			if err != nil {
				s.Status, s.Error, s.ErrorCode = "unreachable", err.Step(), string(err.Kind)
				res[i] = out{s: s}
				return
			}
			s.Packages, s.Rejected = len(r.Packages), len(r.Rejected)
			if len(r.Errors) > 0 || d == nil {
				s.Status, s.Error, s.ErrorCode = "partial", strings.Join(r.Errors, "; "), contract.ErrorCodePartial
				res[i] = out{s: s}
				return
			}
			s.Distro = d.Pretty
			pkgs := serverPackages(a, *d, r, &s)
			res[i] = out{s, pkgs}
		}()
	}
	wg.Wait()
	if in.Counts == nil {
		in.Counts = map[string]int{}
	}
	for _, o := range res {
		in.Servers = append(in.Servers, o.s)
		in.Packages = append(in.Packages, o.pkgs...)
		for _, p := range o.pkgs {
			in.Counts[p.Ecosystem]++
		}
		if o.s.Rejected > 0 {
			in.Errors = append(in.Errors, fmt.Sprintf("%s: %d packages rejected", o.s.ID, o.s.Rejected))
		}
	}
	sortPackages(in.Packages)
	in.intern()
}

// serverPackages turns a server's inventory into the input's packages:
// one per name it is matched by, with the server's packages to upgrade.
func serverPackages(alias string, d inventory.Distro, r *inventory.Result, s *ServerScan) []Package {
	eco := advisories.DistroEcosystem(d.ID, d.VersionID, d.Codename)
	base, _ := advisories.DistroRelease(eco)
	if eco == "" {
		eco = "Linux:" + d.ID // matched by nothing: not verifiable
	}
	s.Ecosystem = eco
	s.Posture = r.Posture
	exposed := map[string]bool{}
	if r.Exposure == nil {
		s.ExposureUnread = true
	} else {
		s.Unattributed = r.Exposure.Unattributed
		for _, p := range r.Exposure.Packages {
			exposed[p] = true
		}
	}
	type key struct{ name, version, path, source string }
	groups := map[key][]string{}
	for _, p := range r.Packages {
		k := key{p.Name, p.Version, p.Location, p.Source}
		if bySource[base] && p.Origin != "" {
			k.name = p.Origin
			if p.OriginVersion != "" {
				k.version = p.OriginVersion
			}
		}
		groups[k] = append(groups[k], p.Name)
	}
	out := make([]Package, 0, len(groups))
	for k, bins := range groups {
		sort.Strings(bins)
		out = append(out, Package{Ecosystem: eco, Name: k.name, Version: k.version, Path: k.path, Source: k.source,
			Machine: alias, Binaries: bins, Exposed: slices.ContainsFunc(bins, func(b string) bool { return exposed[b] }),
			Entry: depscope.Entry{Name: k.name, Version: k.version, Relation: depscope.Direct, Scope: depscope.Production}})
	}
	// Ubuntu's kernel notices test the running kernel, not a package:
	// it is matched as a package of its own, linux-running-….
	if _, ok := advisories.UbuntuRelease(eco); ok && r.Kernel != "" {
		if name, ver, ok := advisories.RunningKernel(r.Kernel); ok {
			out = append(out, Package{Ecosystem: eco, Name: name, Version: ver, Path: "uname -r", Source: "running-kernel",
				Machine: alias, Binaries: []string{name},
				Entry: depscope.Entry{Name: name, Version: ver, Relation: depscope.Direct, Scope: depscope.Production}})
		}
	}
	s.Entries = len(out)
	return out
}

func sortPackages(ps []Package) {
	sort.SliceStable(ps, func(a, b int) bool { return placeCmp(&ps[a], &ps[b]) < 0 })
}

// machineOf is where a package is.
func (in *Input) machineOf(p *Package) string {
	if p.Machine != "" {
		return p.Machine
	}
	return in.Machine
}

// only is the input without the servers not in ids: itself when it has none.
func (in *Input) only(ids map[string]bool) *Input {
	if !slices.ContainsFunc(in.Servers, func(s ServerScan) bool { return !ids[s.ID] }) {
		return in
	}
	c := *in
	c.Servers, c.Counts = nil, maps.Clone(in.Counts)
	for _, s := range in.Servers {
		if ids[s.ID] {
			c.Servers = append(c.Servers, s)
		} else if s.Entries > 0 {
			// By its total: the input may have been loaded in part.
			if c.Counts[s.Ecosystem] -= s.Entries; c.Counts[s.Ecosystem] <= 0 {
				delete(c.Counts, s.Ecosystem)
			}
		}
	}
	c.Packages = make([]Package, 0, len(in.Packages))
	for _, p := range in.Packages {
		if p.Machine == "" || ids[p.Machine] {
			c.Packages = append(c.Packages, p)
		}
	}
	return &c
}

// PackagesRead is how many packages the input holds as the machines list
// them: a server's, not its matched names.
func (in *Input) PackagesRead() int {
	n := in.macPackages()
	for _, s := range in.Servers {
		n += s.Packages
	}
	return n
}

// macPackages is how many packages this scan read on this Mac: not the
// servers', nor those carried from an earlier scan.
func (in *Input) macPackages() int { return in.Total() - in.serverEntries() - in.Carried }

// serverEntries is how many of the input's packages are servers'.
func (in *Input) serverEntries() int {
	n := 0
	for _, s := range in.Servers {
		n += s.Entries
	}
	return n
}
