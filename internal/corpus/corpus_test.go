package corpus

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/depscope"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/walk"
)

var update = flag.Bool("update", false, "rewrite testdata/corpus/golden.txt from the engine's output")

const corpusDir = "../../testdata/corpus"

// snapshot reads the advisory records kept with the corpus.
func snapshot(t *testing.T) map[string][]*advisories.Record {
	t.Helper()
	out := map[string][]*advisories.Record{}
	for _, eco := range advisories.Ecosystems {
		b, err := os.ReadFile(filepath.Join(corpusDir, "advisories", eco+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var recs []*advisories.Record
		if err := json.Unmarshal(b, &recs); err != nil {
			t.Fatal(err)
		}
		out[eco] = recs
	}
	return out
}

// brewSnapshot is Homebrew's advisories.json for the corpus formulae, in
// the file's own shape.
func brewSnapshot(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(corpusDir, "advisories", "Homebrew.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// buildCache serves the records as OSV dumps and runs the real updater, so
// the corpus goes through the same validation and cache as live data.
func buildCache(t *testing.T, recs map[string][]*advisories.Record, brew []byte, ds distros) string {
	t.Helper()
	zips := map[string][]byte{}
	all := maps.Clone(recs)
	maps.Copy(all, ds.recs)
	for eco, rs := range all {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for _, r := range rs {
			w, err := zw.Create(r.ID + ".json")
			if err != nil {
				t.Fatal(err)
			}
			json.NewEncoder(w).Encode(r)
		}
		zw.Close()
		zips["/"+eco+"/all.zip"] = b.Bytes()
	}
	// The distributions' change indexes; Ubuntu's OVAL.
	for base, rs := range ds.recs {
		var csv []string
		for _, r := range rs {
			csv = append(csv, r.Modified.UTC().Format(time.RFC3339)+","+r.ID)
		}
		sort.Sort(sort.Reverse(sort.StringSlice(csv)))
		zips["/"+base+"/modified_id.csv"] = []byte(strings.Join(csv, "\n") + "\n")
	}
	for codename, b := range ds.ovals {
		zips["/oval/com.ubuntu."+codename+".usn.oval.xml.bz2"] = b
	}
	zips["/api/advisories.json"] = brew
	// Node.js's list, and CPython's records in OSV's GIT ecosystem with
	// its change index.
	node, err := os.ReadFile(filepath.Join(corpusDir, "advisories", "Node.json"))
	if err != nil {
		t.Fatal(err)
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(node, &entries); err != nil {
		t.Fatal(err)
	}
	zips["/node/main.tar.gz"] = advisories.NodeArchive(entries)
	// SOFA's feeds for macOS and Safari.
	for _, eco := range []string{advisories.MacOS, advisories.Safari} {
		b, err := os.ReadFile(filepath.Join(corpusDir, "advisories", eco+".json"))
		if err != nil {
			t.Fatal(err)
		}
		zips["/sofa/"+eco+".json"] = b
	}
	// The Marketplace's removed extensions.
	vsm, err := os.ReadFile(filepath.Join(corpusDir, "advisories", "RemovedPackages.md"))
	if err != nil {
		t.Fatal(err)
	}
	zips["/vsm/RemovedPackages.md"] = vsm
	// Homebrew's list of casks, for what is outdated.
	casks, err := os.ReadFile(filepath.Join(corpusDir, "advisories", "casks.json"))
	if err != nil {
		t.Fatal(err)
	}
	zips["/api/cask.json"] = casks
	zips["/releases.json"] = []byte(`{"kind":"heedguard-releases","schema_version":1,"updated":"2026-12-01T00:00:00Z","latest":"0.1.0","withdrawn":[]}`)
	// The runtimes' release calendars.
	for _, n := range []string{"node", "python", "go"} {
		b, err := os.ReadFile(filepath.Join(corpusDir, "advisories", "eol-"+n+".json"))
		if err != nil {
			t.Fatal(err)
		}
		zips["/eol/"+n+".json"] = b
	}
	var psf []map[string]any
	b, err := os.ReadFile(filepath.Join(corpusDir, "advisories", "CPython.json"))
	if err != nil || json.Unmarshal(b, &psf) != nil {
		t.Fatal("CPython.json", err)
	}
	var listed []map[string]any
	for _, r := range psf {
		j, _ := json.Marshal(r)
		zips["/GIT/"+r["id"].(string)+".json"] = j
		listed = append(listed, map[string]any{"id": r["id"], "modified": r["modified"]})
	}
	zips["/v1/querybatch"], _ = json.Marshal(map[string]any{"results": []any{map[string]any{"vulns": listed}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if z, ok := zips[r.URL.Path]; ok {
			http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(z)) // with ranges
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "data"), Config: filepath.Join(dir, "data"), Cache: filepath.Join(dir, "cache")})
	if err != nil {
		t.Fatal(err)
	}
	u := advisories.NewUpdater(st.Paths.Cache)
	u.CVEListBase = "" // no list of every CVE
	u.OSVBase, u.KEVURL, u.HomebrewURL, u.Client = srv.URL, srv.URL+"/kev.json", srv.URL+"/api/advisories.json", srv.Client()
	u.RedHatOVALBase, u.AlpineTrackerBase = srv.URL+"/redhat", srv.URL+"/alpine"
	u.NodeURL, u.OSVQueryURL = srv.URL+"/node/main.tar.gz", srv.URL+"/v1/querybatch"
	u.MacOSURL, u.SafariURL = srv.URL+"/sofa/macOS.json", srv.URL+"/sofa/Safari.json"
	u.VSMarketplaceURL, u.HomebrewCaskURL = srv.URL+"/vsm/RemovedPackages.md", srv.URL+"/api/cask.json"
	u.EOLNodeURL, u.EOLPythonURL, u.EOLGoURL = srv.URL+"/eol/node.json", srv.URL+"/eol/python.json", srv.URL+"/eol/go.json"
	u.UbuntuOVALBase, u.ReleasesURL = srv.URL+"/oval", srv.URL+"/releases.json"
	rs, _ := u.Run(context.Background(), st, append(advisories.Known(), ds.ecos...), advisories.RunID(time.Now()))
	for _, r := range rs {
		if r.Name != "kev" && (r.Err != nil || r.Mode != "full") {
			t.Fatalf("%s: %s %v", r.Name, r.Mode, r.Err)
		}
	}
	return st.Paths.Cache
}

// distros are the servers' advisories: OSV records by distribution,
// Ubuntu's OVAL by codename, and the release ecosystems to update.
type distros struct {
	recs  map[string][]*advisories.Record
	ovals map[string][]byte
	ecos  []string
}

// distroSnapshotOf reads the servers' advisories kept with the corpus.
func distroSnapshotOf(t *testing.T) distros {
	t.Helper()
	ecos := serverEcosystems(serverInput(t))
	recs, ovals := distroSnapshot(t, ecos)
	return distros{recs, ovals, ecos}
}

// corpusCache is the advisory cache built from the corpus's snapshot.
func corpusCache(t *testing.T) string {
	t.Helper()
	return buildCache(t, snapshot(t), brewSnapshot(t), distroSnapshotOf(t))
}

// openDB reads the corpus's cache as of the day its distribution snapshot
// was taken, the newest record it holds: AlmaLinux advisories count for
// Rocky Linux by their age (advisories.BackfillDelay), and the clock would
// make the expected results drift.
func openDB(t *testing.T, cache string) *advisories.DB {
	t.Helper()
	db := advisories.Open(cache)
	recs, _ := distroSnapshot(t, []string{"AlmaLinux:9", "Rocky Linux:9"})
	for _, rs := range recs {
		for _, r := range rs {
			if r.Published.After(db.Now) {
				db.Now = r.Published
			}
		}
	}
	return db
}

// scan runs the engine over the corpus: walk, inventory, scope and match,
// on this Mac and on the corpus's servers.
func scan(t *testing.T, cache string) (*inventory.Result, match.Result) {
	t.Helper()
	inv, pkgs := inventoryCorpus(t)
	pkgs = append(pkgs, serverPackages(serverInput(t))...)
	res := match.Run(openDB(t, cache), match.Input{Packages: pkgs, Now: time.Now()})
	if len(res.Errors) > 0 {
		t.Fatalf("match: %v", res.Errors)
	}
	return inv, res
}

// inventoryCorpus walks and inventories the corpus, with the scope of each
// lockfile entry.
func inventoryCorpus(t *testing.T) (*inventory.Result, []match.Package) {
	t.Helper()
	root, err := filepath.Abs(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	w := walk.Walk([]walk.Root{{Path: root, Exclude: []string{"advisories", "servers"}}}, walk.Options{Now: time.Now()})
	if len(w.Errors) > 0 {
		t.Fatalf("walk: %v", w.Errors)
	}
	env := corpusEnv(t, root)
	inv := inventory.Collect(env, []inventory.Collector{inventory.Lockfiles{Files: w.Candidates}, inventory.Installed{},
		inventory.Pipx{}, inventory.UVTools{}, inventory.CargoInstalls{}, inventory.Gems{}, inventory.Runtimes{}, inventory.System{}, inventory.Apps{}, inventory.EditorExtensions{}, inventory.Casks{}})
	if len(inv.Errors) > 0 {
		t.Fatalf("inventory: %v", inv.Errors)
	}
	var pkgs []match.Package
	scopes := map[string]*depscope.Lockfile{}
	var checked []inventory.Package
	for _, p := range inv.Packages {
		checked = append(checked, p.Checked()...)
	}
	for _, p := range checked {
		mp := match.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Location: p.Location}
		if strings.HasSuffix(p.Source, "lockfile") || p.Source == "go-mod" {
			l, ok := scopes[p.Location]
			if !ok {
				if l, err = depscope.Classify(p.Location); err != nil {
					t.Fatal(err)
				}
				scopes[p.Location] = l
			}
			e := l.Lookup(p.Name, p.Version)
			mp.Relation, mp.Scope = e.Relation, e.Scope
		}
		pkgs = append(pkgs, mp)
	}
	return inv, pkgs
}

// detection is one advisory found for one package at one location.
type detection struct {
	eco, pkg, version, file, id string
	aliases                     []string
	relation, scope             string
	malicious                   bool
}

func detections(t *testing.T, res match.Result) []detection {
	root, _ := filepath.Abs(corpusDir)
	var out []detection
	for _, m := range res.Matches {
		for _, l := range m.Locations {
			rel, err := filepath.Rel(root, l.Path)
			if l.Machine != "" {
				rel = l.Machine + ":" + l.Path // a server's
			} else if err != nil {
				t.Fatal(err)
			}
			for _, id := range l.Advisories {
				var aliases []string
				for _, r := range m.Records {
					if r.ID == id {
						aliases = append([]string{r.ID}, r.Aliases...)
					}
				}
				out = append(out, detection{m.Ecosystem, m.Package, l.Version, filepath.ToSlash(rel), id, aliases, l.Relation, l.Scope, m.Malicious})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].line() < out[j].line() })
	return out
}

func (d detection) line() string {
	s := strings.Join([]string{d.eco, d.pkg, d.version, d.file, d.id}, " ")
	if d.relation != "" {
		s += " " + d.relation + "/" + d.scope
	}
	if d.malicious {
		s += " malicious"
	}
	return s
}

// A case of expected.json: the advisories that must, and must not, be found
// for one package version in one file. Every ID may be any alias.
type expectedCase struct {
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	File      string   `json:"file"`
	Detect    []string `json:"detect"`
	Not       []string `json:"not,omitempty"`
	// Malicious, when given, is whether the finding is of malware.
	Malicious *bool  `json:"malicious,omitempty"`
	Why       string `json:"why"`
}

func TestCorpus(t *testing.T) {
	cache := corpusCache(t)
	inv, res := scan(t, cache)
	dets := detections(t, res)

	b, err := os.ReadFile(filepath.Join(corpusDir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []expectedCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	found := func(c expectedCase, id string) bool {
		for _, d := range dets {
			if d.eco == c.Ecosystem && d.pkg == c.Package && d.version == c.Version && d.file == c.File && slices.Contains(d.aliases, id) {
				return true
			}
		}
		return false
	}
	for _, c := range cases {
		for _, d := range dets {
			if c.Malicious != nil && d.eco == c.Ecosystem && d.pkg == c.Package && d.version == c.Version && d.file == c.File && d.malicious != *c.Malicious {
				t.Errorf("%s %s in %s: malicious is %v (%s)", c.Package, c.Version, c.File, d.malicious, c.Why)
			}
		}
		for _, id := range c.Detect {
			if !found(c, id) {
				t.Errorf("FALSE NEGATIVE: %s %s %s in %s: %s not detected (%s)", c.Ecosystem, c.Package, c.Version, c.File, id, c.Why)
			}
		}
		for _, id := range c.Not {
			if found(c, id) {
				t.Errorf("false positive: %s %s %s in %s: %s detected (%s)", c.Ecosystem, c.Package, c.Version, c.File, id, c.Why)
			}
		}
	}

	// The golden file is the engine's whole output over the corpus, checked
	// against the oracle: a line that disappears is a false negative.
	var got []string
	for _, d := range dets {
		got = append(got, d.line())
	}
	golden := filepath.Join(corpusDir, "golden.txt")
	if *update {
		os.WriteFile(golden, []byte(strings.Join(got, "\n")+"\n"), 0o644)
	}
	b, err = os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimSpace(string(b)), "\n")
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("FALSE NEGATIVE against golden.txt: %s", w)
		}
	}
	for _, g := range got {
		if !slices.Contains(want, g) {
			t.Errorf("new detection, not in golden.txt (check it with the oracle, then -update): %s", g)
		}
	}

	// Homebrew formulae are inventoried from their Cellar receipts and
	// matched against Homebrew's own advisories.
	brew := false
	for _, p := range inv.Packages {
		if p.Ecosystem == "Homebrew" && p.Name == "openssl@3" && p.Version == "3.0.7" {
			brew = true
		}
	}
	if !brew {
		t.Error("the Homebrew formula of the corpus was not inventoried")
	}
	// Casks and apps have no advisory source: what is outdated is checked
	// instead.
	delete(res.Unsupported, "Homebrew-cask")
	delete(res.Unsupported, "macOS-app")
	if len(res.Unsupported) != 0 {
		t.Errorf("ecosystems without advisories: %v", res.Unsupported)
	}
	fmt.Fprintf(os.Stderr, "corpus: %d packages, %d detections\n", len(inv.Packages), len(dets))
}

// corpusEnv points every collector of installed software at the corpus.
func corpusEnv(t *testing.T, root string) inventory.Env {
	return inventory.Env{
		Home:          filepath.Join(root, "runtimes"),
		NVMDir:        filepath.Join(root, "runtimes", ".nvm"),
		BrewPrefixes:  []string{filepath.Join(root, "homebrew")},
		SitePackages:  []string{filepath.Join(root, "pypi", "site-packages")},
		PipxHomes:     []string{filepath.Join(root, "globals", "pipx")},
		UVToolDir:     filepath.Join(root, "globals", "uv-tools"),
		CargoHome:     filepath.Join(root, "globals", "cargo"),
		RubyRoots:     []inventory.RubyRoot{{Manager: "chruby", Glob: filepath.Join(root, "globals", "rubies", "*")}},
		SystemVersion: filepath.Join(root, "system", "SystemVersion.plist"),
		AppDirs:       []string{filepath.Join(root, "apps")},
	}
}
