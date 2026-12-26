package inventory

import (
	"testing"
	"time"
)

func TestDocumentGroupsLocations(t *testing.T) {
	yes, no := true, false
	r := &Result{Packages: []Package{
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", Source: "npm-global", Location: "/z/lib/node_modules/a", Direct: &yes, Manager: "volta"},
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", Source: "npm-global", Location: "/y/lib/node_modules/a", Direct: &yes, Manager: "volta"},
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", Source: "npm-global", Location: "/y/lib/node_modules/a", Direct: &yes, Manager: "volta"},
		{Ecosystem: "npm", Name: "a", Version: "1.0.0", Source: "npm-global", Location: "/x/node_modules/b/node_modules/a", Direct: &no, Manager: "volta"},
		{Ecosystem: "npm", Name: "a", Version: "1.0.1", Source: "npm-global", Location: "/w/a", Direct: &yes, Manager: "volta"},
		{Ecosystem: "macOS-app", Name: "com.x", Version: "2", Source: "macos-app", Location: "/Applications/X.app", Title: "X", Kind: "mac"},
	}}
	doc := Document(r, DocOptions{EngineVersion: "0.1.0", Now: time.Date(2026, 12, 11, 10, 0, 0, 5, time.UTC)})
	if len(doc.Packages) != 4 {
		t.Fatalf("%d entries: %+v", len(doc.Packages), doc.Packages)
	}
	got := doc.Packages[1] // npm a 1.0.0: direct sorts before transitive
	if got.Name != "a" || got.Relation != "direct" || len(got.Locations) != 2 || got.Locations[0] != "/y/lib/node_modules/a" {
		t.Errorf("grouped entry: %+v", got)
	}
	if t2 := doc.Packages[2]; t2.Relation != "transitive" || len(t2.Locations) != 1 {
		t.Errorf("another relation is another entry: %+v", t2)
	}
	if app := doc.Packages[0]; app.Title != "X" || app.AppKind != "mac" || app.Relation != "" {
		t.Errorf("app: %+v", app)
	}
	if doc.Kind != "inventory" || doc.SchemaVersion != 1 || doc.CollectedAt.Nanosecond() != 0 {
		t.Errorf("header: %+v %v", doc.Header, doc.CollectedAt)
	}
}

func TestCheckText(t *testing.T) {
	for s, want := range map[string]bool{"mbook": true, "Ubuntu 24.04": true, "": false, "a\x1bb": false, "a‮b": false, "a\nb": false} {
		if CheckText(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
	if n, v := osRelease("testdata/os-release"); n != "Ubuntu" || v != "24.04" {
		t.Errorf("os-release: %q %q", n, v)
	}
}
