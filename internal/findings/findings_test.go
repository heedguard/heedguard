package findings

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/depscope"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/identity"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/store"
)

// source is an advisory copy in memory.
type source []*advisories.Record

func (s source) Lookup(eco, name string) ([]*advisories.Record, error) {
	var out []*advisories.Record
	for _, r := range s {
		for _, a := range r.Affected {
			if a.Package.Ecosystem == eco && advisories.Normalize(eco, a.Package.Name) == advisories.Normalize(eco, name) {
				out = append(out, r)
				break
			}
		}
	}
	return out, nil
}

func (s source) Get(eco, id string) (*advisories.Record, error) {
	for _, r := range s {
		if r.ID == id {
			return r, nil
		}
	}
	return nil, nil
}

func rec(id, name, fixed string, aliases ...string) *advisories.Record {
	return &advisories.Record{ID: id, Aliases: aliases, Modified: t0, Affected: []advisories.Affected{{
		Package: advisories.Package{Ecosystem: "npm", Name: name},
		Ranges:  []advisories.Range{{Type: "ECOSYSTEM", Events: []advisories.Event{{Introduced: "0"}, {Fixed: fixed}}}},
	}}}
}

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

type pkg struct{ name, version, path string }

// scanner runs scans the way the engine will: inventory, match, assemble,
// advance, write; state carries over between calls.
type scanner struct {
	t     *testing.T
	st    *store.Store
	ids   []contract.Identity
	now   time.Time
	log   []contract.Activity
	other map[string]bool // machines not read in this scan
}

func newScanner(t *testing.T) *scanner {
	s, err := store.New(store.Paths{Data: filepath.Join(t.TempDir(), "d"), Config: filepath.Join(t.TempDir(), "c"), Cache: filepath.Join(t.TempDir(), "x")})
	if err != nil {
		t.Fatal(err)
	}
	return &scanner{t: t, st: s, now: t0}
}

func (s *scanner) scan(src source, pkgs []pkg, withdrawn ...identity.Advisory) *contract.Findings {
	s.t.Helper()
	s.now = s.now.Add(24 * time.Hour)
	inst := NewInstalled()
	var mp []match.Package
	for _, p := range pkgs {
		inst.Add("local", p.path, "npm", p.name, p.version)
		mp = append(mp, match.Package{Ecosystem: "npm", Name: p.name, Version: p.version, Location: p.path, Relation: "direct", Scope: "production"})
	}
	res := match.Run(src, match.Input{Packages: mp, Stored: s.ids, Now: s.now})
	s.ids = res.Identities
	minted := map[string]time.Time{}
	for _, id := range res.Identities {
		minted[id.ID] = id.MintedAt
	}
	var cur []contract.Finding
	for _, m := range res.Matches {
		var locs []Located
		for _, l := range m.Locations {
			loc := fix.Location{Ecosystem: "npm", Name: m.Package, Version: l.Version, Path: l.Path, Source: "npm-lockfile", Format: "npm v3", Entry: depscope.Entry{Relation: depscope.Direct}}
			locs = append(locs, Located{Machine: "local", Site: "S-1", Location: l, Plan: fix.For(m.Records, loc)})
		}
		cur = append(cur, Assemble(m, locs, nil, minted[m.ID], nil))
	}
	if err := s.st.Lock(); err != nil {
		s.t.Fatal(err)
	}
	defer s.st.Unlock()
	prev, err := Read(s.st)
	if err != nil {
		s.t.Fatal(err)
	}
	scanned := map[string]bool{"local": true}
	for m := range s.other {
		scanned[m] = false
	}
	if res.Withdrawn != nil {
		withdrawn = append(withdrawn, res.Withdrawn...)
	}
	out := Advance(Lifecycle{Previous: prev, Current: cur, Installed: inst, Scanned: scanned, Events: res.Events, Withdrawn: withdrawn, Now: s.now})
	s.log = append(s.log, out.Log...)
	doc := Build(Document{EngineVersion: "test", Packages: len(pkgs)}, out.Findings, s.now)
	if err := Write(s.st, doc); err != nil {
		s.t.Fatal(err)
	}
	back, err := Read(s.st)
	if err != nil || back == nil {
		s.t.Fatalf("read back: %v", err)
	}
	return back
}

func one(t *testing.T, f *contract.Findings) contract.Finding {
	t.Helper()
	if len(f.Findings) != 1 {
		t.Fatalf("%d findings: %+v", len(f.Findings), f.Findings)
	}
	return f.Findings[0]
}

func TestOpenAndCarriedOver(t *testing.T) {
	s := newScanner(t)
	src := source{rec("GHSA-1", "lodash", "4.17.21")}
	pkgs := []pkg{{"lodash", "4.17.15", "/r/package-lock.json"}}
	a := one(t, s.scan(src, pkgs))
	if a.State != Open || !a.FirstSeen.Equal(s.now) || !a.LastSeen.Equal(s.now) || a.Locations[0].Fixed != "4.17.21" || a.Fix.Status != "available" {
		t.Fatalf("%+v", a)
	}
	first := a.FirstSeen
	doc := s.scan(src, pkgs)
	b := one(t, doc)
	if b.ID != a.ID || !b.FirstSeen.Equal(first) || !b.LastSeen.Equal(s.now) {
		t.Errorf("carried over: %+v", b)
	}
	if doc.Summary.Counts.Warning+doc.Summary.Counts.Info != 1 {
		t.Errorf("summary %+v", doc.Summary)
	}
}

func TestResolvedByUpgrade(t *testing.T) {
	s := newScanner(t)
	src := source{rec("GHSA-1", "lodash", "4.17.21")}
	a := one(t, s.scan(src, []pkg{{"lodash", "4.17.15", "/r/package-lock.json"}}))
	doc := s.scan(src, []pkg{{"lodash", "4.17.21", "/r/package-lock.json"}})
	b := one(t, doc)
	if b.ID != a.ID || b.State != Resolved || b.ResolvedAt == nil || b.Resolution.Kind != Upgraded ||
		b.Resolution.Detail != "4.17.15 → 4.17.21 in /r/package-lock.json" || b.Locations[0].Version != "4.17.21" || b.Locations[0].Fixed != "" || b.CountsForIcon {
		t.Fatalf("%+v %+v", b, b.Resolution)
	}
	if doc.Summary.Counts.Resolved != 1 {
		t.Errorf("summary %+v", doc.Summary)
	}
	if len(s.log) != 1 || s.log[0].Type != "resolution" || s.log[0].Finding != a.ID || s.log[0].Resolution != Upgraded {
		t.Errorf("log %+v", s.log)
	}
	// Stays 30 days, logged once, then leaves the file.
	for range 29 {
		s.scan(src, []pkg{{"lodash", "4.17.21", "/r/package-lock.json"}})
	}
	if len(s.log) != 1 {
		t.Errorf("logged again: %d lines", len(s.log))
	}
	if doc := s.scan(src, []pkg{{"lodash", "4.17.21", "/r/package-lock.json"}}); len(doc.Findings) != 1 {
		t.Errorf("gone too soon")
	}
	if doc := s.scan(src, []pkg{{"lodash", "4.17.21", "/r/package-lock.json"}}); len(doc.Findings) != 0 {
		t.Errorf("still there after 30 days: %+v", doc.Findings)
	}
}

func TestResolvedByRemoval(t *testing.T) {
	s := newScanner(t)
	src := source{rec("GHSA-1", "lodash", "4.17.21")}
	s.scan(src, []pkg{{"lodash", "4.17.15", "/r/package-lock.json"}, {"lodash", "4.17.15", "/s/package-lock.json"}})
	b := one(t, s.scan(src, []pkg{{"lodash", "4.17.21", "/r/package-lock.json"}}))
	if b.State != Resolved || b.Resolution.Kind != Upgraded || b.Resolution.Detail != "4.17.15 → 4.17.21 in /r/package-lock.json; removed from /s/package-lock.json" {
		t.Fatalf("%+v", b.Resolution)
	}
	s2 := newScanner(t)
	s2.scan(src, []pkg{{"lodash", "4.17.15", "/r/package-lock.json"}})
	if b := one(t, s2.scan(src, nil)); b.Resolution == nil || b.Resolution.Kind != Removed {
		t.Fatalf("%+v", b)
	}
}

// An advisory copy that lost records, or a record that no
// longer applies, never turns findings into resolved ones.
func TestTrimmedAdvisoriesDoNotResolve(t *testing.T) {
	s := newScanner(t)
	full := source{rec("GHSA-1", "lodash", "4.17.21", "CVE-1"), rec("GHSA-2", "minimist", "1.2.6")}
	pkgs := []pkg{{"lodash", "4.17.15", "/r/package-lock.json"}, {"minimist", "1.2.5", "/r/package-lock.json"}}
	s.scan(full, pkgs)
	for _, src := range []source{{}, {rec("GHSA-2", "minimist", "1.2.6")}} {
		doc := s.scan(src, pkgs)
		for _, f := range doc.Findings {
			if f.State == Resolved {
				t.Errorf("trimmed copy resolved %s", f.Package)
			}
			if f.Package == "lodash" && (f.State != Withdrawn || f.WithdrawnReason != NoLongerApplies || f.ResolvedAt != nil) {
				t.Errorf("lodash %+v", f)
			}
		}
		if doc.Summary.Counts.Resolved != 0 {
			t.Errorf("summary %+v", doc.Summary)
		}
	}
	if len(s.log) != 0 {
		t.Errorf("log %+v", s.log)
	}
	// The advisory comes back: the finding reopens with its history.
	doc := s.scan(full, pkgs)
	for _, f := range doc.Findings {
		if f.State != Open || !f.FirstSeen.Equal(t0.Add(24*time.Hour)) {
			t.Errorf("reopened %+v", f)
		}
	}
}

func TestWithdrawnAdvisory(t *testing.T) {
	s := newScanner(t)
	r := rec("GHSA-1", "lodash", "4.17.21", "CVE-1")
	pkgs := []pkg{{"lodash", "4.17.15", "/r/package-lock.json"}}
	s.scan(source{r}, pkgs)
	w := *r
	when := t0
	w.Withdrawn = &when
	b := one(t, s.scan(source{&w}, pkgs))
	if b.State != Withdrawn || b.WithdrawnReason != AdvisoryWithdrawn {
		t.Fatalf("%+v", b)
	}
}

func TestUnreadMachineIsCarriedOver(t *testing.T) {
	s := newScanner(t)
	src := source{rec("GHSA-1", "lodash", "4.17.21")}
	a := one(t, s.scan(src, []pkg{{"lodash", "4.17.15", "/r/package-lock.json"}}))
	// The next scan could not read "local": it sees nothing installed.
	s.other = map[string]bool{"local": true}
	prev, _ := Read(s.st)
	out := Advance(Lifecycle{Previous: prev, Installed: NewInstalled(), Scanned: map[string]bool{"local": false}, Now: s.now.Add(time.Hour)})
	if len(out.Findings) != 1 || out.Findings[0].State != Open || !out.Findings[0].LastSeen.Equal(a.LastSeen) || len(out.Log) != 0 {
		t.Fatalf("%+v", out)
	}
}

// Without the last inventory to carry packages from, a finding on a folder
// that could not be read is still kept.
func TestUnreadFolderIsCarriedOver(t *testing.T) {
	loc := contract.Location{Machine: "local", Path: "/Volumes/D/r/package-lock.json", Version: "1.0.0"}
	prev := &contract.Findings{Findings: []contract.Finding{{ID: "F-1", Kind: "malicious", Ecosystem: "npm", Package: "evil", State: Open, Locations: []contract.Location{loc}}}}
	in := Lifecycle{Previous: prev, Installed: NewInstalled(), Scanned: map[string]bool{"local": true}, Now: time.Now(),
		Unread: func(p string) bool { return strings.HasPrefix(p, "/Volumes/D/") }}
	if out := Advance(in); len(out.Findings) != 1 || out.Findings[0].State != Open || len(out.Log) != 0 {
		t.Errorf("unread: %+v", out)
	}
	in.Unread = func(string) bool { return false }
	if out := Advance(in); out.Findings[0].State != Resolved {
		t.Errorf("read: %+v", out)
	}
}

func TestMaliciousUninstalled(t *testing.T) {
	s := newScanner(t)
	mal := &advisories.Record{ID: "MAL-2026-1", Modified: t0, Affected: []advisories.Affected{{
		Package: advisories.Package{Ecosystem: "npm", Name: "colrs-term"}, Versions: []string{"2.1.4"},
	}}}
	a := one(t, s.scan(source{mal}, []pkg{{"colrs-term", "2.1.4", "/r/package-lock.json"}}))
	if a.Kind != "malicious" || a.Level != "urgent" || !a.CountsForIcon {
		t.Fatalf("%+v", a)
	}
	b := one(t, s.scan(source{mal}, nil))
	if b.State != Resolved || b.Resolution.Kind != MaliciousUninstalled || b.CountsForIcon {
		t.Fatalf("%+v %+v", b, b.Resolution)
	}
}

// A hijacked release GitHub marks as malware is urgent, and once
// updated it is still a malicious package that was there: no shield.
func TestMarkedMalwareUpdated(t *testing.T) {
	s := newScanner(t)
	r := &advisories.Record{ID: "GHSA-1", Modified: t0, Affected: []advisories.Affected{{
		Package:  advisories.Package{Ecosystem: "npm", Name: "ua-parser-js"},
		Versions: []string{"0.7.29"},
		Ranges:   []advisories.Range{{Type: "SEMVER", Events: []advisories.Event{{Introduced: "0.7.29"}, {Fixed: "0.7.30"}}}},
	}}}
	r.DatabaseSpecific.CWEs, r.DatabaseSpecific.Reviewed = []string{advisories.EmbeddedMalware}, true
	a := one(t, s.scan(source{r}, []pkg{{"ua-parser-js", "0.7.29", "/r/package-lock.json"}}))
	if a.Kind != "malicious" || a.Level != "urgent" || !a.CountsForIcon || a.Locations[0].Fixed != "0.7.30" {
		t.Fatalf("%+v", a)
	}
	b := one(t, s.scan(source{r}, []pkg{{"ua-parser-js", "0.7.30", "/r/package-lock.json"}}))
	if b.State != Resolved || b.Resolution.Kind != MaliciousUninstalled {
		t.Fatalf("%+v %+v", b, b.Resolution)
	}
}

func TestMergeKeepsHistory(t *testing.T) {
	now := t0.Add(48 * time.Hour)
	prev := &contract.Findings{Findings: []contract.Finding{
		{ID: "F-A", Package: "x", State: Open, FirstSeen: t0.Add(time.Hour), Locations: []contract.Location{{Machine: "local", Path: "/p", Version: "1"}}},
		{ID: "F-B", Package: "x", State: Open, FirstSeen: t0, Locations: []contract.Location{{Machine: "local", Path: "/p", Version: "1"}}},
	}}
	out := Advance(Lifecycle{
		Previous: prev, Current: []contract.Finding{{ID: "F-A", Package: "x"}}, Installed: NewInstalled(),
		Scanned: map[string]bool{"local": true}, Events: []identity.Event{{Kind: "merged", ID: "F-A", From: []string{"F-B"}}}, Now: now,
	})
	if len(out.Findings) != 1 || !out.Findings[0].FirstSeen.Equal(t0) || len(out.Log) != 0 {
		t.Fatalf("%+v", out)
	}
	// Split: both new IDs inherit the old history.
	out = Advance(Lifecycle{
		Previous: &contract.Findings{Findings: prev.Findings[1:]}, Current: []contract.Finding{{ID: "F-C"}, {ID: "F-D"}}, Installed: NewInstalled(),
		Scanned: map[string]bool{"local": true}, Events: []identity.Event{{Kind: "split", ID: "F-B", From: []string{"F-C", "F-D"}}}, Now: now,
	})
	if len(out.Findings) != 2 || !out.Findings[0].FirstSeen.Equal(t0) || !out.Findings[1].FirstSeen.Equal(t0) {
		t.Fatalf("%+v", out.Findings)
	}
}

// The file Build writes is the contract the app reads.
func TestWrittenFileMeetsTheContract(t *testing.T) {
	s := newScanner(t)
	src := source{rec("GHSA-1", "lodash", "4.17.21"), rec("GHSA-2", "minimist", "1.2.6")}
	s.scan(src, []pkg{{"lodash", "4.17.15", "/r/package-lock.json"}, {"minimist", "1.2.5", "/r/package-lock.json"}})
	s.scan(src, []pkg{{"lodash", "4.17.21", "/r/package-lock.json"}, {"minimist", "1.2.5", "/r/package-lock.json"}})
	data, err := s.st.ReadFile(store.FindingsFile, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := contract.CheckHeader(data, contract.KindFindings); err != nil {
		t.Fatal(err)
	}
	doc, _ := Read(s.st)
	states := []string{}
	for _, f := range doc.Findings {
		states = append(states, f.State)
		if (f.State == Resolved) != (f.ResolvedAt != nil && f.Resolution != nil) {
			t.Errorf("%+v", f)
		}
	}
	if !slices.Equal(states, []string{Open, Resolved}) {
		t.Errorf("order %v", states)
	}
}

// The same cases as insideALevelTheWorstGoesFirst of the app.
func TestSortWorstFirst(t *testing.T) {
	make := func(id, pkg string, sev *contract.Severity, reasons ...string) contract.Finding {
		return contract.Finding{ID: id, Package: pkg, State: Open, Level: level.Warning, Severity: sev, LevelReasons: reasons}
	}
	text := func(s string) *contract.Severity { return &contract.Severity{Text: s} }
	kev := make("F-08", "kev", nil)
	kev.KEV = &contract.KEV{Added: "2026-01-01"}
	fs := []contract.Finding{
		make("F-01", "unscored", nil, level.ReasonUnscored),
		make("F-02", "low", text("LOW")),
		make("F-03", "zlib", text("HIGH")),
		make("F-04", "scored", &contract.Severity{CVSSVector: "CVSS:3.1/x", CVSSScore: 9.8, Text: "LOW"}),
		make("F-06", "bash", text("HIGH")),
		make("F-05", "bash", text("HIGH")),
		make("F-07", "exposed", text("MODERATE"), level.ReasonExposed),
		kev,
	}
	Sort(fs)
	var got []string
	for _, f := range fs {
		got = append(got, f.ID)
	}
	if want := []string{"F-08", "F-07", "F-04", "F-05", "F-06", "F-03", "F-02", "F-01"}; !slices.Equal(got, want) {
		t.Errorf("order %v, want %v", got, want)
	}
}
