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

// lab is a small tree of repos with advisories, and the commands run on it.
type lab struct {
	t         *testing.T
	dir, tree string
	st        *store.Store // that of the next command
	now       time.Time
	src       *budget.Source
}

func newLab(t *testing.T) *lab {
	spec := budget.Spec{Repos: 8, NPMPerRepo: 150, PyPIRepos: 2, PyPIPerRepo: 20, Installed: 400, Names: 600,
		NPMAdv: 1500, PyPIAdv: 200, GoAdv: 50, CratesAdv: 20, GemAdv: 20}
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	l := &lab{t: t, dir: dir, tree: filepath.Join(dir, "Developer"), now: time.Now().UTC().Truncate(time.Second)}
	if err := budget.Tree(l.tree, spec); err != nil {
		t.Fatal(err)
	}
	l.src = budget.NewSource(spec)
	srv := httptest.NewServer(l.src)
	oldStore, oldClock, oldUpd, oldEnv := openStore, clock, newUpdater, inventoryEnv
	t.Cleanup(func() {
		srv.Close()
		openStore, clock, newUpdater, inventoryEnv = oldStore, oldClock, oldUpd, oldEnv
	})
	l.st = l.storeAt("one")
	openStore = func() (*store.Store, error) { return l.st, nil }
	clock = func() time.Time { return l.now }
	newUpdater = func(cache string) *advisories.Updater {
		u := advisories.NewUpdater(cache)
		u.CVEListBase = "" // no list of every CVE
		budget.Point(u, srv.URL)
		u.Client = srv.Client()
		return u
	}
	inventoryEnv = func() (inventory.Env, error) { return inventory.Env{Home: filepath.Join(dir, "home")}, nil }
	return l
}

func (l *lab) storeAt(name string) *store.Store {
	l.t.Helper()
	root := filepath.Join(l.dir, name)
	st, err := store.New(store.Paths{Data: filepath.Join(root, "d"), Config: filepath.Join(root, "d"), Cache: filepath.Join(root, "c")})
	if err != nil {
		l.t.Fatal(err)
	}
	return st
}

func (l *lab) try(args ...string) (int, string) {
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return code, out.String() + errOut.String()
}

func (l *lab) run(args ...string) string {
	l.t.Helper()
	code, out := l.try(args...)
	if code != ExitOK {
		l.t.Fatalf("heedguard %s: %d\n%s", strings.Join(args, " "), code, out)
	}
	return out
}

func (l *lab) read() *contract.Findings {
	l.t.Helper()
	doc, err := findings.Read(l.st)
	if err != nil || doc == nil {
		l.t.Fatal(err)
	}
	return doc
}

// likeAFullScan runs a command, and on a copy of the files a full scan: they
// must leave the same findings.
func (l *lab) likeAFullScan(args ...string) string {
	l.t.Helper()
	other := filepath.Join(l.dir, "two")
	os.RemoveAll(other)
	copyDir(l.t, filepath.Join(l.dir, "one"), other)
	l.now = l.now.Add(time.Minute)
	out := l.run(args...)
	part, one := l.read(), l.st
	l.st = l.storeAt("two")
	l.run("scan")
	full := l.read()
	l.st = one
	part.Scan, full.Scan = contract.Scan{}, contract.Scan{}
	x, _ := json.MarshalIndent(part, "", " ")
	y, _ := json.MarshalIndent(full, "", " ")
	if !bytes.Equal(x, y) {
		l.t.Errorf("%s and the full scan differ:\n%s", strings.Join(args, " "), firstDifference(string(x), string(y)))
	}
	return out
}

func findingByID(doc *contract.Findings, id string) contract.Finding {
	for _, f := range doc.Findings {
		if f.ID == id {
			return f
		}
	}
	return contract.Finding{}
}

// Checking a finding again says of it what a full scan would, leaves
// the dates of the last scan, does not look at anything else, and what it
// read holds in the next match.
func TestScanFinding(t *testing.T) {
	l := newLab(t)
	l.run("config", "add-folder", l.tree)
	l.run("update")
	l.run("scan")
	before := l.read()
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

	held, err := os.ReadFile(a.Locations[0].Path)
	if err != nil {
		t.Fatal(err)
	}

	// Nothing changed: still open, and only its dates move.
	l.now = l.now.Add(time.Minute)
	if out := l.run("scan", "--finding", a.ID); !strings.Contains(out, a.ID+": open") {
		t.Errorf("unchanged:\n%s", out)
	}

	// Fixed: as a full scan over the same files says, for every finding.
	setVersion(t, a.Locations[0].Path, a.Package, "99.0.0")
	if out := l.likeAFullScan("scan", "--finding", a.ID); !strings.Contains(out, a.ID+": resolved") {
		t.Errorf("fixed:\n%s", out)
	}
	part := l.read()
	if !part.Scan.FinishedAt.Equal(before.Scan.FinishedAt) || !part.GeneratedAt.Equal(l.now) {
		t.Errorf("dates: scan %v, want %v; generated %v", part.Scan.FinishedAt, before.Scan.FinishedAt, part.GeneratedAt)
	}

	// What else changed is left to the next scan; what was read is kept.
	setVersion(t, b.Locations[0].Path, b.Package, "99.0.0")
	l.now = l.now.Add(time.Minute)
	l.run("scan", "--finding", a.ID)
	if s := findingByID(l.read(), b.ID).State; s != "open" {
		t.Errorf("a finding that was not asked about: %s", s)
	}
	in, err := scan.Load(l.st.Paths.Cache)
	if err != nil || in == nil {
		t.Fatal(err)
	}
	if _, err := scan.Evaluate(l.st, advisories.Open(l.st.Paths.Cache), in, scan.Options{Run: "r", Now: l.now}); err != nil {
		t.Fatal(err)
	}
	if s := findingByID(l.read(), a.ID).State; s != "resolved" {
		t.Errorf("after the next match: %s", s)
	}

	// A disk that is not connected does not resolve it.
	if err := os.Rename(l.tree, l.tree+".off"); err != nil {
		t.Fatal(err)
	}
	if out := l.run("scan", "--finding", b.ID); !strings.Contains(out, b.ID+": open") || !strings.Contains(out, "could not read") {
		t.Errorf("disconnected:\n%s", out)
	}
	os.Rename(l.tree+".off", l.tree)
	// A lockfile that is gone does.
	os.Remove(b.Locations[0].Path)
	if out := l.run("scan", "--finding", b.ID); !strings.Contains(out, b.ID+": resolved") {
		t.Errorf("removed:\n%s", out)
	}
	if code, out := l.try("scan", "--finding", "F-0000000000"); code != ExitError || !strings.Contains(out, "no finding") {
		t.Errorf("unknown: %d %s", code, out)
	}
	// Nor does a lockfile that is half written, whoever reads it.
	c := findingByID(before, a.ID)
	os.WriteFile(c.Locations[0].Path, held, 0o644)
	l.now = l.now.Add(time.Minute)
	l.run("scan")
	if s := findingByID(l.read(), a.ID).State; s != "open" {
		t.Fatalf("installed again: %s", s)
	}
	os.WriteFile(c.Locations[0].Path, held[:len(held)/2], 0o644)
	if out := l.run("scan", "--finding", a.ID); !strings.Contains(out, a.ID+": open") || !strings.Contains(out, "could not read") {
		t.Errorf("half written:\n%s", out)
	}
	l.now = l.now.Add(time.Minute)
	l.run("scan")
	if s := findingByID(l.read(), a.ID).State; s != "open" {
		t.Errorf("half written, after a full scan: %s", s)
	}
	// Without the saved inventory it is a full scan.
	os.Remove(filepath.Join(l.st.Paths.Cache, scan.InputFile))
	l.now = l.now.Add(time.Minute)
	l.run("scan", "--finding", b.ID)
	if !l.read().Scan.FinishedAt.Equal(l.now) {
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
