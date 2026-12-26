package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/inventory"
)

func withCorpusEnv(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../../testdata/corpus")
	if err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	oldEnv, oldHost, oldClock := inventoryEnv, inventoryHost, clock
	inventoryEnv = func() (inventory.Env, error) {
		return inventory.Env{
			Home:         home,
			BrewPrefixes: []string{filepath.Join(root, "homebrew")},
			SitePackages: []string{filepath.Join(root, "pypi", "site-packages")},
		}, nil
	}
	inventoryHost = func() contract.Host {
		return contract.Host{Name: "test", OS: contract.OS{Name: "macOS", Version: "27.2"}, Arch: "arm64"}
	}
	clock = func() time.Time { return time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { inventoryEnv, inventoryHost, clock = oldEnv, oldHost, oldClock })
	return root
}

// The --json output of an example tree reads as contract.Inventory with no
// unknown field.
func TestInventoryJSON(t *testing.T) {
	root := withCorpusEnv(t)
	var out, errb bytes.Buffer
	if code := Run([]string{"inventory", "--json", root}, &out, &errb); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if _, err := contract.CheckHeader(out.Bytes(), contract.KindInventory); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	dec.DisallowUnknownFields()
	var doc contract.Inventory
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.Host.Name != "test" || doc.EngineVersion == "" || doc.CollectedAt.IsZero() {
		t.Errorf("header fields: %+v", doc.Host)
	}
	find := func(eco, name, version string) []contract.InventoryPackage {
		var ps []contract.InventoryPackage
		for _, p := range doc.Packages {
			if p.Ecosystem == eco && p.Name == name && p.Version == version {
				ps = append(ps, p)
			}
		}
		return ps
	}
	for _, p := range doc.Packages {
		if len(p.Locations) == 0 {
			t.Errorf("%s: no location", p.Name)
		}
		for _, l := range p.Locations {
			if !filepath.IsAbs(l) {
				t.Errorf("%s: relative location %q", p.Name, l)
			}
		}
	}
	if ps := find("npm", "minimist", "1.2.5"); len(ps) == 0 || ps[0].Relation != "transitive" || ps[0].Scope != "production" {
		t.Errorf("minimist: %+v", ps)
	}
	if ps := find("Homebrew", "git", "2.45.0"); len(ps) != 1 || ps[0].Relation != "direct" || ps[0].Source != "homebrew-formula" {
		t.Errorf("git formula: %+v", ps)
	}
	roots := map[string]bool{}
	for _, r := range doc.Roots {
		roots[r.Source+" "+r.Path] = true
	}
	if !roots["lockfiles "+root] {
		t.Errorf("walked folder not among the roots: %v", doc.Roots)
	}
	if doc.Rejected == nil || doc.NotVerifiable == nil {
		t.Error("arrays must be present, even empty")
	}
}

func TestInventoryText(t *testing.T) {
	withCorpusEnv(t)
	var out, errb bytes.Buffer
	if code := Run([]string{"inventory"}, &out, &errb); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if s := out.String(); !strings.HasPrefix(s, "test · macOS 27.2 · arm64") || !strings.Contains(s, "Homebrew") || strings.Contains(s, "npm") {
		t.Errorf("without folders only installed software is listed:\n%s", s)
	}
	if code := Run([]string{"inventory", "/does/not/exist"}, &out, &errb); code != ExitError {
		t.Errorf("missing folder: exit %d", code)
	}
}
