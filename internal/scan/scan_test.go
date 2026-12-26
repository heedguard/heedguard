package scan

import (
	"github.com/heedguard/heedguard/internal/advisories"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/depscope"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/store"
)

func newStore(t *testing.T) *store.Store {
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "d"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func newDB(st *store.Store) *advisories.DB { return advisories.Open(st.Paths.Cache) }

// An update that brings nothing still moves the advisory date in
// findings.json, or status would call fresh data stale.
func TestRefreshAdvisories(t *testing.T) {
	st := newStore(t)
	if err := RefreshAdvisories(st); err != nil {
		t.Fatalf("before the first scan: %v", err)
	}
	if f, _ := findings.Read(st); f != nil {
		t.Fatal("RefreshAdvisories wrote findings.json before any scan")
	}
	old := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	now := old.Add(30 * time.Hour)
	doc := findings.Build(findings.Document{EngineVersion: "test", Advisories: contract.AdvisoryStatus{UpdatedAt: old}}, nil, old)
	state := contract.State{Header: contract.Header{Kind: contract.KindState, SchemaVersion: 1}, LastUpdateAt: &now,
		AdvisoryWatermarks: []contract.Watermark{{Name: "osv-npm", NewestModified: now, Records: 7}}}
	st.Lock()
	findings.Write(st, doc)
	st.WriteJSON(store.StateFile, state)
	st.Unlock()
	if err := RefreshAdvisories(st); err != nil {
		t.Fatal(err)
	}
	f, err := findings.Read(st)
	if err != nil || !f.Advisories.UpdatedAt.Equal(now) || len(f.Advisories.Sources) != 1 || f.Advisories.Sources[0].Records != 7 {
		t.Errorf("advisories: %+v, %v", f.Advisories, err)
	}
	if !f.GeneratedAt.Equal(doc.GeneratedAt) {
		t.Error("the rest of the file changed")
	}
}

// The saved input reads back the same, and an unreadable or old one is
// ignored: the next scan writes it again.
func TestSaveLoad(t *testing.T) {
	cache := t.TempDir()
	if in, err := Load(cache); in != nil || err != nil {
		t.Fatalf("nothing saved: %v, %v", in, err)
	}
	in := Input{Version: inputVersion, Machine: Local, Name: "mac", Status: "ok", Repos: nil, NotVerif: []contract.NotVerifiable{},
		Packages: []Package{
			{Ecosystem: "npm", Name: "a", Version: "1.0.0", Path: "/r/package-lock.json", Entry: depscope.Entry{Name: "a", Relation: depscope.Direct, Via: []string{"a"}}},
			{Ecosystem: "npm", Name: "a", Version: "2.0.0", Path: "/r/package-lock.json"},
			{Ecosystem: "Homebrew", Name: "git", Version: "2.45.0", Path: "/opt/homebrew/Cellar/git/2.45.0"},
		}}
	if err := Save(cache, in); err != nil {
		t.Fatal(err)
	}
	got, err := Load(cache)
	if err != nil || got == nil || len(got.Packages) != 3 || got.Packages[0].Entry.Via[0] != "a" || got.Name != "mac" {
		t.Fatalf("Load: %+v, %v", got, err)
	}
	// Homebrew brings the runtimes' calendars: a formula may be a line.
	// HeedGuard's own releases are always there.
	if e := got.Ecosystems(); strings.Join(e, " ") != "EOL-CPython EOL-Go EOL-Node HeedGuard Homebrew npm" {
		t.Errorf("ecosystems: %v", e)
	}
	v, err := LoadVersions(cache)
	if err != nil || len(v) != 2 || len(v[VersionKey{"npm", "a", "/r/package-lock.json", ""}]) != 2 {
		t.Errorf("LoadVersions: %v, %v", v, err)
	}

	os.WriteFile(filepath.Join(cache, InputFile), []byte("not gzip"), 0o600)
	if got, err := Load(cache); got != nil || err != nil {
		t.Errorf("unreadable input: %v, %v", got, err)
	}
	in.Version = inputVersion + 1
	Save(cache, in)
	if got, err := Load(cache); got != nil || err != nil {
		t.Errorf("another version: %v, %v", got, err)
	}
}

func TestChangesSince(t *testing.T) {
	old := Versions{
		{"npm", "a", "/r", ""}: {"1.0.0"},
		{"npm", "b", "/r", ""}: {"1.0.0"},
	}
	in := &Input{Packages: []Package{
		{Ecosystem: "npm", Name: "a", Version: "1.1.0", Path: "/r"},
		{Ecosystem: "npm", Name: "c", Version: "3.0.0", Path: "/r"},
	}}
	c := changesSince(old, in)
	if c.Installed.Count != 1 || c.Updated.Count != 1 || c.Removed.Count != 1 || c.Updated.First[0] != "npm a 1.0.0 → 1.1.0" {
		t.Errorf("changes: %+v", c)
	}
	if changesSince(nil, in) != nil {
		t.Error("the first scan has no changes to report")
	}
}
