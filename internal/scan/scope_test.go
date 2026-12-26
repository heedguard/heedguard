package scan

import (
	"slices"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
)

// An update loads the packages of every open finding, also those of a
// server: without them, the finding would pass for resolved until the next
// scan.
func TestScopeHasTheFindingsOfServers(t *testing.T) {
	st := newStore(t)
	now := time.Now().UTC()
	const eco, dpkg = "Ubuntu:noble", "/var/lib/dpkg/status"
	pkg := func(name, version, path, source string) Package {
		return Package{Ecosystem: eco, Name: name, Version: version, Path: path, Source: source, Machine: "web"}
	}
	in := Input{Version: inputVersion, Machine: Local, Status: "ok", StartedAt: now, ReadAt: now,
		Servers: []ServerScan{{ID: "web", Status: "ok", Ecosystem: eco, Packages: 3}},
		Packages: []Package{
			pkg("redis-server", "5:7.0.15-1", dpkg, "dpkg"),
			pkg("linux-running-6.8.0-generic", "6.8.0-44", "uname -r", "running-kernel"),
			pkg("bash", "5.2.21-2", dpkg, "dpkg"),
		}}
	if err := Save(st.Paths.Cache, in); err != nil {
		t.Fatal(err)
	}
	var fs []contract.Finding
	for i, p := range in.Packages[:2] {
		fs = append(fs, contract.Finding{ID: []string{"F-1", "F-2"}[i], Kind: "advisory", State: findings.Open, Level: "info",
			Ecosystem: p.Ecosystem, Package: p.Name, FirstSeen: now, LastSeen: now,
			Locations: []contract.Location{{Machine: "web", Path: p.Path, Version: p.Version}}})
	}
	st.Lock()
	defer st.Unlock()
	if err := findings.Write(st, findings.Build(findings.Document{}, fs, now)); err != nil {
		t.Fatal(err)
	}

	// The CVEs without a fix of a release are matched in it.
	if s, err := ScopeFor(st, newDB(st), nil, []string{"Ubuntu CVE:noble"}); err != nil || !s.whole[eco] {
		t.Errorf("new CVEs without a fix do not load %s: %v", eco, err)
	}

	scope, err := ScopeFor(st, newDB(st), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	part, err := LoadScoped(st.Paths.Cache, scope)
	if err != nil || part == nil {
		t.Fatalf("%+v %v", part, err)
	}
	var got []string
	for _, p := range part.Packages {
		got = append(got, p.Name)
	}
	if want := []string{"redis-server", "linux-running-6.8.0-generic"}; !slices.Equal(got, want) {
		t.Errorf("loaded %q, want %q", got, want)
	}
}
