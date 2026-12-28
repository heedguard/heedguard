package scan

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/store"
)

const lockA, lockB = "/r/a/package-lock.json", "/r/b/package-lock.json"

func npm(name, version, path string) Package {
	return Package{Ecosystem: "npm", Name: name, Version: version, Path: path, Source: "npm-lockfile"}
}

// mac is an inventory of this Mac read at a time.
func mac(at time.Time, ps ...Package) *Input {
	in := &Input{Version: inputVersion, Machine: Local, Name: "mac", Status: "ok", StartedAt: at, ReadAt: at, Packages: ps, Counts: map[string]int{}}
	for _, p := range ps {
		in.Counts[p.Ecosystem]++
	}
	sortPackages(in.Packages)
	return in
}

func malware(id, name, version string) *advisories.Record {
	r := &advisories.Record{ID: id, Modified: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	r.Affected = []advisories.Affected{{Package: advisories.Package{Ecosystem: "npm", Name: name}, Versions: []string{version}}}
	return r
}

// machine runs scans and matches over a store with the advisories it knows.
type machine struct {
	t    *testing.T
	st   *store.Store
	recs []*advisories.Record
}

func (m *machine) db() *advisories.DB {
	db := newDB(m.st)
	for _, r := range m.recs {
		db.AddSynthetic(r)
	}
	return db
}

func (m *machine) scan(in *Input) *contract.Findings {
	m.t.Helper()
	rep, err := Evaluate(m.st, m.db(), in, Options{Run: "r", Now: in.ReadAt, Full: true, PreviousFrom: m.st.Paths.Cache})
	if err != nil {
		m.t.Fatal(err)
	}
	if err := Save(m.st.Paths.Cache, *in); err != nil {
		m.t.Fatal(err)
	}
	return rep.Findings
}

// update matches again after an update that brought the changed IDs.
func (m *machine) update(now time.Time, scope *Scope) *contract.Findings {
	m.t.Helper()
	in, err := LoadScoped(m.st.Paths.Cache, scope)
	if err != nil {
		m.t.Fatal(err)
	}
	rep, err := Evaluate(m.st, m.db(), in, Options{Run: "u", Now: now})
	if err != nil {
		m.t.Fatal(err)
	}
	return rep.Findings
}

func evil(doc *contract.Findings) *contract.Finding {
	i := slices.IndexFunc(doc.Findings, func(f contract.Finding) bool { return f.Package == "evil" })
	if i < 0 {
		return nil
	}
	return &doc.Findings[i]
}

// A package uninstalled before its malware advisory came out is an urgent
// finding with the days it was here and no command, until the history
// forgets it.
func TestPastMalware(t *testing.T) {
	m := &machine{t: t, st: newStore(t)}
	d := func(n int) time.Time { return time.Date(2026, 9, 1, 12, 0, 0, 0, time.Local).AddDate(0, 0, n) }
	m.scan(mac(d(0), npm("ok", "1.0.0", lockA)))
	m.scan(mac(d(1), npm("ok", "1.0.0", lockA), npm("evil", "6.6.6", lockA), npm("other", "1.0.0", lockA)))
	m.scan(mac(d(3), npm("ok", "1.0.0", lockA), npm("evil", "6.6.6", lockA), npm("other", "1.0.0", lockA)))
	// evil is updated and other uninstalled: nobody knows anything yet.
	if f := m.scan(mac(d(4), npm("ok", "1.0.0", lockA), npm("evil", "6.6.7", lockA))); len(f.Findings) != 0 {
		t.Fatalf("before the advisory: %+v", f.Findings)
	}

	// The advisory arrives with an update that loads only its package. An
	// ordinary advisory about what is gone is nothing to do.
	cve := malware("GHSA-aaaa-bbbb-cccc", "other", "1.0.0")
	m.recs = []*advisories.Record{malware("MAL-2026-1", "evil", "6.6.6"), cve}
	doc := m.update(d(5), PackageScope("npm", "evil"))
	f := evil(doc)
	if f == nil || len(doc.Findings) != 1 {
		t.Fatalf("after the advisory: %+v", doc.Findings)
	}
	l := f.Locations[0]
	if f.Kind != "malicious" || f.Level != "urgent" || f.State != "open" || !f.CountsForIcon || f.Fix != nil ||
		len(f.Locations) != 1 || l.Path != lockA || l.Version != "6.6.6" || l.Machine != Local ||
		l.SeenFrom != "2026-09-02" || l.SeenUntil != "2026-09-04" || l.Command != nil ||
		len(l.UnavailableReasons) != 1 || l.UnavailableReasons[0].Code != "malicious_past" {
		t.Errorf("finding: %+v", f)
	}
	id := f.ID

	// It stays the same finding, scan after scan, for 90 days.
	now := npm("evil", "6.6.7", lockA)
	if f := evil(m.scan(mac(d(6), now))); f == nil || f.ID != id || f.State != "open" {
		t.Errorf("next scan: %+v", f)
	}
	if f := evil(m.scan(mac(d(3+90), now))); f == nil || f.State != "open" {
		t.Errorf("on day 90: %+v", f)
	}
	f = evil(m.scan(mac(d(3+91), now)))
	if f == nil || f.State != "resolved" || f.Resolution.Kind != findings.MaliciousUninstalled {
		t.Errorf("once forgotten: %+v", f)
	}
}

// The advisory and the uninstall may reach the same scan.
func TestPastMalwareSameScan(t *testing.T) {
	m := &machine{t: t, st: newStore(t)}
	at := time.Date(2026, 9, 1, 12, 0, 0, 0, time.Local)
	m.scan(mac(at, npm("evil", "6.6.6", lockA)))
	m.recs = []*advisories.Record{malware("MAL-2026-1", "evil", "6.6.6")}
	in := mac(at.AddDate(0, 0, 1))
	if f := evil(m.scan(in)); f == nil || f.State != "open" || f.Locations[0].SeenUntil != "2026-09-01" {
		t.Errorf("%+v", f)
	}
	// Nothing of npm is left, but its advisories are still downloaded.
	if head, err := LoadHeader(m.st.Paths.Cache); err != nil || !slices.Contains(head.Ecosystems(), "npm") {
		t.Errorf("ecosystems: %v, %v", head, err)
	}
}

// A malicious package the user was told about resolves when it goes: it is
// not brought back as something that was installed.
func TestToldMalwareIsNotPast(t *testing.T) {
	m := &machine{t: t, st: newStore(t), recs: []*advisories.Record{malware("MAL-2026-1", "evil", "6.6.6")}}
	at := time.Date(2026, 9, 1, 12, 0, 0, 0, time.Local)
	if f := evil(m.scan(mac(at, npm("evil", "6.6.6", lockA)))); f == nil || f.State != "open" || f.Locations[0].SeenUntil != "" {
		t.Fatalf("installed: %+v", f)
	}
	for i := 1; i < 3; i++ {
		if f := evil(m.scan(mac(at.AddDate(0, 0, i)))); f == nil || f.State != "resolved" {
			t.Errorf("scan %d after uninstalling: %+v", i, f)
		}
	}
}

// One finding holds where it is and where it was, what is installed first.
// An advisory that is withdrawn withdraws it: nothing was fixed.
func TestPastAndInstalled(t *testing.T) {
	m := &machine{t: t, st: newStore(t)}
	at := time.Date(2026, 9, 1, 12, 0, 0, 0, time.Local)
	m.scan(mac(at, npm("evil", "6.6.6", lockA), npm("evil", "6.6.6", lockB)))
	b := npm("evil", "6.6.6", lockB)
	m.recs = []*advisories.Record{malware("MAL-2026-1", "evil", "6.6.6")}
	f := evil(m.scan(mac(at.AddDate(0, 0, 1), b)))
	if f == nil || len(f.Locations) != 2 || f.Locations[0].Path != lockB || f.Locations[0].SeenUntil != "" || f.Locations[1].SeenUntil == "" || f.Fix == nil {
		t.Fatalf("%+v", f)
	}
	// Uninstalled there too: what is left is where it was before.
	f = evil(m.scan(mac(at.AddDate(0, 0, 2))))
	if f == nil || f.State != "open" || len(f.Locations) != 1 || f.Locations[0].Path != lockA {
		t.Fatalf("%+v", f)
	}
	m.recs[0].Withdrawn = &at
	if f = evil(m.scan(mac(at.AddDate(0, 0, 3)))); f == nil || f.State != "withdrawn" || f.WithdrawnReason != findings.AdvisoryWithdrawn {
		t.Errorf("withdrawn: %+v", f)
	}
}

// A CVE in a package that goes resolves, though the history remembers it.
func TestHistoryDoesNotKeepOthersOpen(t *testing.T) {
	m := &machine{t: t, st: newStore(t), recs: []*advisories.Record{malware("GHSA-aaaa-bbbb-cccc", "evil", "6.6.6")}}
	at := time.Date(2026, 9, 1, 12, 0, 0, 0, time.Local)
	m.scan(mac(at, npm("evil", "6.6.6", lockA)))
	if f := evil(m.scan(mac(at.AddDate(0, 0, 1)))); f == nil || f.State != "resolved" || f.Resolution.Kind != findings.Removed {
		t.Errorf("%+v", f)
	}
}

func TestRemember(t *testing.T) {
	st := newStore(t)
	at := time.Date(2026, 9, 1, 12, 0, 0, 0, time.Local)
	day := func(n int) time.Time { return at.AddDate(0, 0, n) }
	run := func(in *Input) []Package {
		t.Helper()
		if err := st.Lock(); err != nil {
			t.Fatal(err)
		}
		defer st.Unlock()
		// Twice, as when a scan dies before it saves the inventory.
		for range 2 {
			if err := in.remember(st, nil, nil, in.StartedAt, in.ReadAt); err != nil {
				t.Fatal(err)
			}
		}
		if err := Save(st.Paths.Cache, *in); err != nil {
			t.Fatal(err)
		}
		got, err := readHistory(st, nil)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	list := func(ps []Package) string {
		var s []string
		for _, p := range ps {
			s = append(s, p.Name+"@"+p.Version+" "+p.Since+" "+p.Until)
		}
		return strings.Join(s, ", ")
	}
	x := npm("x", "1.0.0", lockA)
	brew := Package{Ecosystem: "Homebrew", Name: "git", Version: "2.45.0", Path: "/opt/git"}
	server := Package{Ecosystem: "Debian:13", Name: "tar", Version: "1", Path: "/var/lib/dpkg/status", Machine: "web"}
	if got := run(mac(day(0), x, x, brew, server)); len(got) != 0 {
		t.Errorf("first scan: %s", list(got))
	}
	// Only what can be malware, on this Mac.
	if got := list(run(mac(day(2)))); got != "x@1.0.0 2026-09-01 2026-09-01" {
		t.Errorf("gone: %s", got)
	}
	// Back again: installed since the first time, and no longer past.
	in := mac(day(3), x, x)
	if got := run(in); len(got) != 0 || in.Packages[0].Since != "2026-09-01" || in.Packages[1].Since != "2026-09-01" {
		t.Errorf("back: %s, since %+v", list(got), in.Packages)
	}
	if got := list(run(mac(day(5)))); got != "x@1.0.0 2026-09-01 2026-09-04" {
		t.Errorf("gone again: %s", got)
	}
	// What the user excludes is forgotten.
	in = mac(day(6))
	in.Excluded = []string{filepath.Dir(lockA)}
	if got := run(in); len(got) != 0 {
		t.Errorf("excluded: %s", list(got))
	}

	// A damaged file does not stop the scans; a newer one does.
	path := filepath.Join(st.Paths.Data, store.HistoryFile)
	os.WriteFile(path, []byte("not gzip"), 0o600)
	if got, err := readHistory(st, nil); got != nil || err != nil {
		t.Errorf("damaged: %v, %v", got, err)
	}
	f, _ := os.Create(path)
	zw := gzip.NewWriter(f)
	zw.Write([]byte(`{"kind":"history","schema_version":99}` + "\n"))
	zw.Close()
	f.Close()
	if _, err := readHistory(st, nil); err == nil {
		t.Error("a newer version was read")
	}
}
