package cli

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/budget"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/store"
)

// setVersion writes another version of a package in a package-lock.json.
func setVersion(t *testing.T, path, name, version string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	p, ok := doc["packages"].(map[string]any)["node_modules/"+name].(map[string]any)
	if !ok {
		t.Fatalf("%s is not in %s", name, path)
	}
	p["version"] = version
	b, _ = json.Marshal(doc)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// Checking a finding again says of it what a full scan would, leaves
// the dates of the last scan, does not look at anything else, and what it
// read holds in the next match.
func TestScanFinding(t *testing.T) {
	spec := budget.Spec{Repos: 8, NPMPerRepo: 150, PyPIRepos: 2, PyPIPerRepo: 20, Installed: 400, Names: 600,
		NPMAdv: 1500, PyPIAdv: 200, GoAdv: 50, CratesAdv: 20, GemAdv: 20}
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	tree := filepath.Join(dir, "Developer")
	if err := budget.Tree(tree, spec); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(budget.NewSource(spec))
	defer srv.Close()
	newStoreAt := func(root string) *store.Store {
		st, err := store.New(store.Paths{Data: filepath.Join(root, "d"), Config: filepath.Join(root, "d"), Cache: filepath.Join(root, "c")})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	cur := newStoreAt(filepath.Join(dir, "one"))
	now := time.Now().UTC().Truncate(time.Second)
	oldStore, oldClock, oldUpd, oldEnv := openStore, clock, newUpdater, inventoryEnv
	t.Cleanup(func() { openStore, clock, newUpdater, inventoryEnv = oldStore, oldClock, oldUpd, oldEnv })
	openStore = func() (*store.Store, error) { return cur, nil }
	clock = func() time.Time { return now }
	newUpdater = func(cache string) *advisories.Updater {
		u := advisories.NewUpdater(cache)
		u.CVEListBase = "" // no list of every CVE
		budget.Point(u, srv.URL)
		u.Client = srv.Client()
		return u
	}
	inventoryEnv = func() (inventory.Env, error) { return inventory.Env{Home: filepath.Join(dir, "home")}, nil }
	try := func(args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := Run(args, &out, &errOut)
		return code, out.String() + errOut.String()
	}
	run := func(args ...string) string {
		t.Helper()
		code, out := try(args...)
		if code != ExitOK {
			t.Fatalf("heedguard %s: %d\n%s", strings.Join(args, " "), code, out)
		}
		return out
	}
	read := func() *contract.Findings {
		t.Helper()
		doc, err := findings.Read(cur)
		if err != nil || doc == nil {
			t.Fatal(err)
		}
		return doc
	}
	get := func(doc *contract.Findings, id string) contract.Finding {
		for _, f := range doc.Findings {
			if f.ID == id {
				return f
			}
		}
		return contract.Finding{}
	}

	run("config", "add-folder", tree)
	run("update")
	run("scan")
	before := read()
	// Two findings of npm packages in one lockfile each, fixable.
	var picked []contract.Finding
	for _, f := range before.Findings {
		if f.Ecosystem == "npm" && f.State == "open" && len(f.Locations) == 1 && f.Locations[0].Fixed != "" &&
			strings.HasSuffix(f.Locations[0].Path, "package-lock.json") && (len(picked) == 0 || picked[0].Package != f.Package) {
			picked = append(picked, f)
		}
		if len(picked) == 2 {
			break
		}
	}
	if len(picked) < 2 {
		t.Fatal("the tree has too few findings")
	}
	a, b := picked[0], picked[1]

	// Nothing changed: still open, and only its dates move.
	now = now.Add(time.Minute)
	if out := run("scan", "--finding", a.ID); !strings.Contains(out, a.ID+": open") {
		t.Errorf("unchanged:\n%s", out)
	}

	// Fixed: as a full scan over the same files says, for every finding.
	setVersion(t, a.Locations[0].Path, a.Package, "99.0.0")
	copyDir(t, filepath.Join(dir, "one"), filepath.Join(dir, "two"))
	now = now.Add(time.Minute)
	if out := run("scan", "--finding", a.ID); !strings.Contains(out, a.ID+": resolved") {
		t.Errorf("fixed:\n%s", out)
	}
	part := read()
	if !part.Scan.FinishedAt.Equal(before.Scan.FinishedAt) || !part.GeneratedAt.Equal(now) {
		t.Errorf("dates: scan %v, want %v; generated %v", part.Scan.FinishedAt, before.Scan.FinishedAt, part.GeneratedAt)
	}
	one := cur
	cur = newStoreAt(filepath.Join(dir, "two"))
	run("scan")
	full := read()
	part.Scan, full.Scan = contract.Scan{}, contract.Scan{}
	x, _ := json.MarshalIndent(part, "", " ")
	y, _ := json.MarshalIndent(full, "", " ")
	if !bytes.Equal(x, y) {
		t.Errorf("the check and the full scan differ:\n%s", firstDifference(string(x), string(y)))
	}
	cur = one

	// What else changed is left to the next scan; what was read is kept.
	setVersion(t, b.Locations[0].Path, b.Package, "99.0.0")
	now = now.Add(time.Minute)
	run("scan", "--finding", a.ID)
	if s := get(read(), b.ID).State; s != "open" {
		t.Errorf("a finding that was not asked about: %s", s)
	}
	in, err := scan.Load(cur.Paths.Cache)
	if err != nil || in == nil {
		t.Fatal(err)
	}
	if _, err := scan.Evaluate(cur, advisories.Open(cur.Paths.Cache), in, scan.Options{Run: "r", Now: now}); err != nil {
		t.Fatal(err)
	}
	if s := get(read(), a.ID).State; s != "resolved" {
		t.Errorf("after the next match: %s", s)
	}

	// A disk that is not connected does not resolve it.
	if err := os.Rename(tree, tree+".off"); err != nil {
		t.Fatal(err)
	}
	if out := run("scan", "--finding", b.ID); !strings.Contains(out, b.ID+": open") || !strings.Contains(out, "could not read") {
		t.Errorf("disconnected:\n%s", out)
	}
	os.Rename(tree+".off", tree)
	// A lockfile that is gone does.
	os.Remove(b.Locations[0].Path)
	if out := run("scan", "--finding", b.ID); !strings.Contains(out, b.ID+": resolved") {
		t.Errorf("removed:\n%s", out)
	}
	if code, out := try("scan", "--finding", "F-0000000000"); code != ExitError || !strings.Contains(out, "no finding") {
		t.Errorf("unknown: %d %s", code, out)
	}
	// Without the saved inventory it is a full scan.
	os.Remove(filepath.Join(cur.Paths.Cache, scan.InputFile))
	now = now.Add(time.Minute)
	run("scan", "--finding", b.ID)
	if !read().Scan.FinishedAt.Equal(now) {
		t.Error("without a saved inventory it did not scan")
	}
}

func firstDifference(a, b string) string {
	x, y := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := range min(len(x), len(y)) {
		if x[i] != y[i] {
			from := max(0, i-12)
			return strings.Join(x[from:min(len(x), i+4)], "\n") + "\n--- full\n" + strings.Join(y[from:min(len(y), i+4)], "\n")
		}
	}
	return "one is longer"
}
