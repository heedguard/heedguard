package findings

import (
	"errors"
	"io/fs"
	"slices"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/store"
)

var compare = match.Compare

// maxNamed is how many of the versions a malware report lists are kept.
const maxNamed = 5

// Located is one location of a match with its plan and site.
type Located struct {
	Machine  string
	Site     string // site ID from fix.Sites
	Location match.Location
	Plan     fix.Plan
	// Exposed: the package here is exposed to the network.
	Exposed bool
	// TestData: this location is a test input.
	TestData TestData
	// SeenFrom and SeenUntil are the days of the first and last scans that
	// saw it, when it is no longer installed.
	SeenFrom, SeenUntil string
	// Install is the contract's, of a malicious package.
	Install string
}

// TestData is how a location is test data, from least to most: a
// finding is as much as its least location.
type TestData int

const (
	NotTestData TestData = iota
	// AutoTestData: a lockfile under testdata, fixtures or __fixtures__.
	AutoTestData
	// MarkedTestData: under a folder the user marked (config add-test-data).
	MarkedTestData
)

// testData is the least of the locations' test data. A malicious package or
// a KEV advisory needs every location in a marked folder: by folder name
// alone, hiding it would be easier than muting it.
func testData(locs []Located, strict bool) bool {
	if len(locs) == 0 {
		return false
	}
	least := MarkedTestData
	for _, l := range locs {
		least = min(least, l.TestData)
	}
	return least.Counts(strict)
}

// Counts reports whether a location is test data for its finding; strict is
// for a malicious package or a KEV advisory.
func (t TestData) Counts(strict bool) bool {
	return t == MarkedTestData || t == AutoTestData && !strict
}

// Assemble turns one match into an open finding: advisories, level, fix
// and locations. First and last seen, state and history are Advance's.
// mintedAt is when its identity was minted, for the baseline.
func Assemble(m match.Match, locs []Located, kev map[string]advisories.KEVEntry, mintedAt time.Time, baselineAt *time.Time) contract.Finding {
	f := contract.Finding{
		ID:        m.ID,
		Kind:      "advisory",
		Ecosystem: m.Ecosystem,
		Package:   m.Package,
		Machine:   m.Machine, // a server's: carried over while it cannot be read
		Aliases:   slices.Clone(m.Aliases),
		State:     Open,
	}
	if f.Aliases == nil {
		f.Aliases = []string{}
	}
	if m.Malicious {
		f.Kind = "malicious"
	}
	src := "osv"
	switch m.Ecosystem {
	case "Homebrew":
		src = "homebrew"
	case "Node":
		src = "nodejs"
	case "macOS", "Safari":
		src = "sofa"
	}
	for _, r := range m.Records {
		s := src
		if advisories.IsBackfill(m.Ecosystem, r) {
			s = advisories.BackfillSource // AlmaLinux's, for Rocky Linux
		}
		f.Advisories = append(f.Advisories, contract.AdvisoryRef{ID: r.ID, Source: s, Modified: r.Modified})
	}
	var plans []fix.Plan
	for _, l := range locs {
		if l.SeenUntil == "" {
			plans = append(plans, l.Plan)
		}
		cl := contract.Location{
			Machine: l.Machine, Site: l.Site, Path: l.Location.Path, Version: l.Location.Version,
			Relation: l.Location.Relation, Scope: l.Location.Scope,
			FixKind: l.Plan.Kind, Command: l.Plan.Command, CommandUnavailable: l.Plan.Unavailable, UnavailableReasons: contract.Reasons(l.Plan.Reason),
			PinnedBy: l.Plan.PinnedBy, Unneeded: l.Plan.Unneeded, SeenFrom: l.SeenFrom, SeenUntil: l.SeenUntil, Install: l.Install,
			Fixed: l.Plan.Fixed, FixedMajor: fix.Major(m.Ecosystem, l.Location.Version, l.Plan.Fixed),
		}
		cl.NamedVersions = l.Location.Named
		if n := len(cl.NamedVersions); n > maxNamed {
			cl.NamedVersions, cl.MoreNamed = cl.NamedVersions[:maxNamed], n-maxNamed
		}
		if cl.Command != nil {
			cl.CommandUnavailable, cl.UnavailableReasons = "", nil
		}
		f.Locations = append(f.Locations, cl)
	}
	if len(plans) > 0 {
		f.Fix = fix.Status(m.Ecosystem, plans)
	}
	a := level.Assess(level.Input{
		Records: m.Records, Malicious: m.Malicious,
		Exposed:      slices.ContainsFunc(locs, func(l Located) bool { return l.Exposed }),
		FixAvailable: fix.Available(f.Fix), Development: level.Development(f.Locations),
	}, kev)
	f.Level, f.LevelReasons, f.Severity, f.KEV = a.Level, a.Reasons, a.Severity, a.KEV
	strict := m.Malicious || a.KEV != nil
	if testData(locs, strict) {
		f.LevelReasons = append(f.LevelReasons, level.ReasonTestData)
	}
	// The real locations go first, then what is still installed: they are
	// the ones to fix.
	for i, l := range locs {
		f.Locations[i].TestData = l.TestData.Counts(strict)
	}
	slices.SortStableFunc(f.Locations, func(a, b contract.Location) int {
		switch {
		case a.TestData == b.TestData && (a.SeenUntil == "") == (b.SeenUntil == ""):
			return 0
		case a.TestData == b.TestData && a.SeenUntil == "":
			return -1
		case a.TestData == b.TestData:
			return 1
		case b.TestData:
			return -1
		}
		return 1
	})
	f.New = level.New(f.Level, mintedAt, baselineAt)
	return f
}

// Document is everything findings.json holds besides the findings.
type Document struct {
	EngineVersion string
	Scan          contract.Scan
	Advisories    contract.AdvisoryStatus
	BaselineAt    *time.Time
	Packages      int
	Sites         []contract.Site
	NotVerifiable []contract.NotVerifiable
}

// Build fills the icon flags and the summary and returns the document.
func Build(d Document, fs []contract.Finding, now time.Time) *contract.Findings {
	sites := map[string]contract.Site{}
	for _, s := range d.Sites {
		sites[s.ID] = s
	}
	for i := range fs {
		fs[i].CountsForIcon = level.CountsForIcon(&fs[i], sites)
	}
	if d.Sites == nil {
		d.Sites = []contract.Site{}
	}
	if d.NotVerifiable == nil {
		d.NotVerifiable = []contract.NotVerifiable{}
	}
	if fs == nil {
		fs = []contract.Finding{}
	}
	return &contract.Findings{
		Header:        contract.Header{Kind: contract.KindFindings, SchemaVersion: contract.Versions[contract.KindFindings]},
		EngineVersion: d.EngineVersion,
		GeneratedAt:   now,
		Scan:          d.Scan,
		Advisories:    d.Advisories,
		BaselineAt:    d.BaselineAt,
		Summary:       level.Summarize(fs, d.Packages, len(d.NotVerifiable), now),
		Sites:         d.Sites,
		Findings:      fs,
		NotVerifiable: d.NotVerifiable,
	}
}

// Read returns the previous findings.json, or nil when there is none yet.
// The caller holds the store's lock.
func Read(s *store.Store) (*contract.Findings, error) {
	var f contract.Findings
	err := s.ReadJSON(store.FindingsFile, contract.KindFindings, &f)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// Write replaces findings.json atomically. The caller holds the lock.
func Write(s *store.Store, f *contract.Findings) error {
	return s.WriteJSON(store.FindingsFile, f)
}

// KeepMachines drops everything about the machines not in ids, and says
// whether there was any. A server the user removed is never read again:
// carried over like one that does not answer, its findings would stay for
// good. They are forgotten, not resolved, since nothing was fixed.
func KeepMachines(f *contract.Findings, ids map[string]bool, now time.Time) bool {
	gone := func(id string) bool { return id != "" && !ids[id] }
	before := len(f.Findings) + len(f.Sites) + len(f.NotVerifiable) + len(f.Scan.Machines)
	f.Findings = slices.DeleteFunc(f.Findings, func(x contract.Finding) bool { return gone(x.Machine) })
	f.Sites = slices.DeleteFunc(f.Sites, func(x contract.Site) bool { return gone(x.Machine) })
	f.NotVerifiable = slices.DeleteFunc(f.NotVerifiable, func(x contract.NotVerifiable) bool { return gone(x.Machine) })
	packages := f.Summary.Packages
	f.Scan.Machines = slices.DeleteFunc(f.Scan.Machines, func(x contract.MachineScanned) bool {
		if gone(x.ID) {
			packages -= x.Packages
			return true
		}
		return false
	})
	if len(f.Findings)+len(f.Sites)+len(f.NotVerifiable)+len(f.Scan.Machines) == before {
		return false
	}
	f.Summary = level.Summarize(f.Findings, max(packages, 0), len(f.NotVerifiable), now)
	return true
}
