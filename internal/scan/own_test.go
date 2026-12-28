package scan

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
)

// writeReleases puts HeedGuard's list of releases where the update would.
func writeReleases(t *testing.T, cache, latest string, withdrawn ...string) {
	t.Helper()
	dir := filepath.Join(cache, "advisories", advisories.Releases)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "releases.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	json.NewEncoder(z).Encode(advisories.ReleaseList{Kind: "heedguard-releases", SchemaVersion: 1, Latest: latest, Withdrawn: withdrawn})
	z.Close()
	f.Close()
}

func TestOwnVersion(t *testing.T) {
	st := newStore(t)
	now := time.Now()
	const app = "/Applications/HeedGuard.app"
	in := Input{Machine: Local, Name: "mac", Status: "ok", ReadAt: now, StartedAt: now, Packages: []Package{
		{Ecosystem: "macOS-app", Name: "dev.heedguard.app", Version: "0.1.0", Path: app, Kind: "mac", Source: "macos-app"},
		{Ecosystem: "Homebrew-cask", Name: "heedguard", Version: "0.1.0", Path: "/opt/homebrew/Caskroom/heedguard/0.1.0", Source: "homebrew-cask"},
	}}
	var doc *contract.Findings
	own := func(version string) *contract.Finding {
		t.Helper()
		now = now.Add(time.Minute)
		if _, err := Evaluate(st, advisories.Open(st.Paths.Cache), &in, Options{EngineVersion: version, Run: "r", Now: now, Full: true}); err != nil {
			t.Fatal(err)
		}
		var err error
		if doc, err = findings.Read(st); err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(doc.Findings, func(f contract.Finding) bool { return f.Check == ownCheck })
		if i < 0 {
			return nil
		}
		return &doc.Findings[i]
	}
	unknown := func() bool {
		return slices.ContainsFunc(doc.NotVerifiable, func(n contract.NotVerifiable) bool { return n.Check == ownCheck })
	}

	if f := own("0.1.0"); f != nil || !unknown() {
		t.Errorf("without a list: %+v, not verifiable %v", f, unknown())
	}
	if f := own("dev"); f != nil || unknown() {
		t.Errorf("a local build: %+v", f)
	}
	writeReleases(t, st.Paths.Cache, "0.1.0")
	if f := own("0.1.0"); f != nil || unknown() {
		t.Errorf("up to date: %+v", f)
	}

	writeReleases(t, st.Paths.Cache, "0.2.0")
	f := own("0.1.0")
	if f == nil || f.Level != "info" || f.State != findings.Open || f.CountsForIcon {
		t.Fatalf("a newer one: %+v", f)
	}
	if c := doc.Summary.Counts; c.Info != 0 || doc.Summary.Verdict != "clear" {
		t.Errorf("a newer one is in no count: %+v", doc.Summary)
	}
	id := f.ID
	if l := f.Locations[0]; l.Path != app || l.Version != "0.1.0" || l.Latest != "0.2.0" || l.Command == nil || l.Command.Text != "brew upgrade --cask 'heedguard/tap/heedguard'" {
		t.Errorf("a newer one: %+v %+v", l, l.Command)
	}

	writeReleases(t, st.Paths.Cache, "0.2.0", "0.1.0")
	f = own("0.1.0")
	if f == nil || f.ID != id || f.Level != "urgent" || !f.CountsForIcon || !slices.Equal(f.LevelReasons, []string{"withdrawn_release"}) || doc.Summary.Verdict != "urgent" {
		t.Fatalf("withdrawn: %+v", f)
	}

	// Without the list it cannot be said to be fixed.
	dir := filepath.Join(st.Paths.Cache, "advisories", advisories.Releases)
	os.RemoveAll(dir)
	if f = own("0.1.0"); f == nil || f.State != findings.Open || f.Level != "urgent" || !unknown() {
		t.Errorf("the list is gone: %+v", f)
	}

	// Nothing safe to install, and not from Homebrew: no command.
	writeReleases(t, st.Paths.Cache, "", "0.1.0")
	if f = own("0.1.0"); f.Locations[0].Command != nil || f.Locations[0].UnavailableReasons[0].Code != "own_no_release" {
		t.Errorf("no release: %+v", f.Locations[0])
	}
	writeReleases(t, st.Paths.Cache, "0.2.0", "0.1.0")
	casks := in.Packages
	in.Packages = casks[:1]
	if f = own("0.1.0"); f.Locations[0].Command != nil || f.Locations[0].UnavailableReasons[0].Code != "own_no_cask" {
		t.Errorf("no cask: %+v", f.Locations[0])
	}
	in.Packages = casks

	// The new engine runs before the inventory is read again.
	if f = own("0.2.0"); f == nil || f.State != findings.Resolved || f.Resolution.Kind != findings.Upgraded || f.Locations[0].Version != "0.2.0" {
		t.Errorf("upgraded: %+v", f)
	}

	if doc.Summary.Counts.Resolved != 1 {
		t.Errorf("leaving a withdrawn release is a problem solved: %+v", doc.Summary.Counts)
	}

	// Off: forgotten, not resolved.
	writeReleases(t, st.Paths.Cache, "0.3.0")
	if f = own("0.2.0"); f == nil || f.State != findings.Open {
		t.Fatalf("newer again: %+v", f)
	}
	if f = own("0.3.0"); f == nil || f.State != findings.Resolved || doc.Summary.Counts.Resolved != 0 {
		t.Errorf("upgrading a good release is no problem solved: %+v %+v", f, doc.Summary.Counts)
	}
	writeReleases(t, st.Paths.Cache, "0.4.0")
	if f = own("0.2.0"); f == nil || f.State != findings.Open {
		t.Fatalf("newer once more: %+v", f)
	}
	cfg := config.Default()
	if err := config.Set(&cfg, "checks.own_version", "false"); err != nil {
		t.Fatal(err)
	}
	if err := st.Lock(); err != nil {
		t.Fatal(err)
	}
	err := config.Save(st, cfg)
	st.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if f = own("0.2.0"); f != nil || unknown() {
		t.Errorf("off: %+v", f)
	}
}

func TestOwnPath(t *testing.T) {
	old := executable
	defer func() { executable = old }()
	for in, want := range map[string]string{
		"/Users/a/Applications/HeedGuard.app/Contents/MacOS/heedguard": "/Users/a/Applications/HeedGuard.app",
		"/usr/local/bin/heedguard-none":                                "/usr/local/bin/heedguard-none",
	} {
		executable = func() (string, error) { return in, nil }
		if got := ownPath(); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
