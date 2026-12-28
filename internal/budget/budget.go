// Package budget builds the reference corpus of the resource budgets:
// a tree of repos and an advisory source, both generated from
// a fixed seed, so that every run measures the same work. The test that
// measures them is internal/cli's TestBudgets.
package budget

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
)

// Resource budgets, measured on the reference corpus.
const (
	ScanWall     = 60 * time.Second // full scan in the foreground
	ScanCPU      = 60 * time.Second
	ScanMemory   = 300 << 20
	PathWall     = 10 * time.Second // some paths read again, with their match (scan --path)
	RecheckWall  = 2 * time.Second  // findings checked again (scan --finding), while the user waits
	LookCPU      = 1 * time.Second  // a scheduled run with nothing due and nothing changed
	UpdateWall   = 10 * time.Second // incremental update, with its match
	UpdateMemory = 150 << 20
	Disk         = 200 << 20 // data and cache folders
)

// Spec sizes a corpus.
type Spec struct {
	Repos       int // npm repos
	NPMPerRepo  int // packages per npm lockfile
	PyPIRepos   int // Poetry repos
	PyPIPerRepo int
	Installed   int // npm names installed are drawn from the first ones
	Names       int // npm names with advisories
	NPMAdv      int // advisories per ecosystem
	PyPIAdv     int
	GoAdv       int
	CratesAdv   int
	GemAdv      int
	RustRepos   int // Cargo repos, as large as a big workspace
	RustPerRepo int
	RubyRepos   int // Bundler repos
	RubyPerRepo int
	NodeAdv     int // Node.js's list
	CPythonAdv  int // PSF records in OSV's GIT ecosystem, listed by its query
	Runtimes    int // installs of each of Node.js, CPython and Go, in the home folder
	Extensions  int // VS Code extensions in the home folder; the first four are flagged
	Changed     int // npm advisories the incremental update changes
	Decoys      int // folders with ordinary files, for the walk
}

// Reference is the corpus the budgets are checked on: about half the
// packages of the largest developer tree measured, with an
// advisory base a quarter the size of OSV's npm.
var Reference = Spec{Repos: 120, NPMPerRepo: 400, PyPIRepos: 20, PyPIPerRepo: 60, Installed: 6000, Names: 60000,
	NPMAdv: 60000, PyPIAdv: 15000, GoAdv: 5000, CratesAdv: 2000, GemAdv: 2000, RustRepos: 4, RustPerRepo: 800, RubyRepos: 6, RubyPerRepo: 150,
	NodeAdv: 250, CPythonAdv: 250, Runtimes: 4, Extensions: 160, Changed: 300, Decoys: 3000}

// Home writes the runtimes of s into the home folder: Node.js with fnm,
// CPython with pyenv and Go with golang.org/dl.
func Home(home string, s Spec) error {
	for i := range s.Runtimes {
		for _, d := range []string{
			fmt.Sprintf(".local/share/fnm/node-versions/v%d.%d.0/installation", 18+2*i, i),
			fmt.Sprintf(".pyenv/versions/3.%d.%d", 10+i, i),
			fmt.Sprintf("sdk/go1.%d.%d", 22+i, i),
		} {
			if err := os.MkdirAll(filepath.Join(home, d), 0o755); err != nil {
				return err
			}
		}
	}
	if s.Extensions == 0 {
		return nil
	}
	dir := filepath.Join(home, ".vscode", "extensions")
	var list []any
	for i := range s.Extensions {
		rel := fmt.Sprintf("%s-1.0.0", extName(i))
		if err := os.MkdirAll(filepath.Join(dir, rel), 0o755); err != nil {
			return err
		}
		list = append(list, map[string]any{"identifier": map[string]string{"id": extName(i)}, "version": "1.0.0", "relativeLocation": rel})
	}
	b, _ := json.Marshal(list)
	return os.WriteFile(filepath.Join(dir, "extensions.json"), b, 0o644)
}

// extName is the ID of a generated editor extension.
func extName(i int) string { return fmt.Sprintf("budget.ext-%04d", i) }

// Point sends every source of an updater to the server at base.
func Point(u *advisories.Updater, base string) {
	u.OSVBase, u.KEVURL, u.HomebrewURL, u.NodeURL = base, base+"/kev.json", base+"/brew.json", base+"/node/main.tar.gz"
	u.OSVQueryURL = base + "/v1/querybatch"
	u.PyPIURL, u.GoIndexURL, u.RubyGemsURL = base+"/published/pypi", base+"/published/go", base+"/published/gems"
	u.MacOSURL, u.SafariURL, u.VSMarketplaceURL = base+"/sofa/macOS.json", base+"/sofa/Safari.json", base+"/vsm/RemovedPackages.md"
	u.HomebrewCaskURL, u.ReleasesURL = base+"/api/cask.json", base+"/releases.json"
	u.EOLNodeURL, u.EOLPythonURL, u.EOLGoURL = base+"/eol/node.json", base+"/eol/python.json", base+"/eol/go.json"
}

// Tree writes the repos under dir.
func Tree(dir string, s Spec) error {
	r := rand.New(rand.NewPCG(1, 2))
	write := func(path string, b []byte) error {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		return os.WriteFile(path, b, 0o644)
	}
	for i := range s.Repos {
		repo := filepath.Join(dir, fmt.Sprintf("app-%03d", i))
		if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
			return err
		}
		pkgs := map[string]string{}
		for len(pkgs) < s.NPMPerRepo {
			pkgs[npmName(r.IntN(s.Installed))] = fmt.Sprintf("1.%d.%d", r.IntN(20), r.IntN(10))
		}
		names := sortedKeys(pkgs)
		deps := map[string]string{}
		for _, n := range names[:min(40, len(names))] {
			deps[n] = pkgs[n]
		}
		root := map[string]any{"name": filepath.Base(repo), "version": "1.0.0", "dependencies": deps}
		lock := map[string]any{"": root}
		for _, n := range names {
			lock["node_modules/"+n] = map[string]any{"version": pkgs[n]}
		}
		pj, _ := json.MarshalIndent(root, "", "  ")
		pl, _ := json.MarshalIndent(map[string]any{"name": root["name"], "version": "1.0.0", "lockfileVersion": 3, "requires": true, "packages": lock}, "", "  ")
		if err := write(filepath.Join(repo, "package.json"), pj); err != nil {
			return err
		}
		if err := write(filepath.Join(repo, "package-lock.json"), pl); err != nil {
			return err
		}
		// node_modules is skipped by the walk, as on a real machine.
		if err := write(filepath.Join(repo, "node_modules", "x", "package.json"), []byte(`{"name":"x"}`)); err != nil {
			return err
		}
	}
	for i := range s.PyPIRepos {
		repo := filepath.Join(dir, fmt.Sprintf("svc-%03d", i))
		if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
			return err
		}
		var b strings.Builder
		seen := map[string]bool{}
		for len(seen) < s.PyPIPerRepo {
			n := pypiName(r.IntN(s.PyPIPerRepo * 10))
			if seen[n] {
				continue
			}
			seen[n] = true
			fmt.Fprintf(&b, "[[package]]\nname = %q\nversion = \"2.%d.0\"\ndescription = \"\"\noptional = false\npython-versions = \"*\"\nfiles = []\n\n", n, r.IntN(10))
		}
		b.WriteString("[metadata]\nlock-version = \"2.0\"\npython-versions = \"^3.8\"\ncontent-hash = \"x\"\n")
		if err := write(filepath.Join(repo, "poetry.lock"), []byte(b.String())); err != nil {
			return err
		}
		if err := write(filepath.Join(repo, "pyproject.toml"), []byte("[tool.poetry]\nname = \"svc\"\nversion = \"0.1.0\"\n")); err != nil {
			return err
		}
	}
	for i := range s.RustRepos {
		repo := filepath.Join(dir, fmt.Sprintf("rs-%03d", i))
		var b strings.Builder
		b.WriteString("version = 4\n\n[[package]]\nname = \"rs\"\nversion = \"0.1.0\"\ndependencies = [\n")
		for j := range 40 {
			fmt.Fprintf(&b, " \"budget-crate-%04d\",\n", j)
		}
		b.WriteString("]\n")
		for j := range s.RustPerRepo {
			fmt.Fprintf(&b, "\n[[package]]\nname = \"budget-crate-%04d\"\nversion = \"1.%d.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n", j, r.IntN(10))
			if j+40 < s.RustPerRepo {
				fmt.Fprintf(&b, "dependencies = [\n \"budget-crate-%04d\",\n]\n", j+40)
			}
		}
		if err := write(filepath.Join(repo, "Cargo.lock"), []byte(b.String())); err != nil {
			return err
		}
		if err := write(filepath.Join(repo, "Cargo.toml"), []byte("[package]\nname = \"rs\"\nversion = \"0.1.0\"\n\n[dev-dependencies]\nbudget-crate-0000 = \"1\"\n")); err != nil {
			return err
		}
	}
	for i := range s.RubyRepos {
		repo := filepath.Join(dir, fmt.Sprintf("rb-%03d", i))
		var b strings.Builder
		b.WriteString("GEM\n  remote: https://rubygems.org/\n  specs:\n")
		for j := range s.RubyPerRepo {
			fmt.Fprintf(&b, "    budget-gem-%04d (2.%d.0)\n", j, r.IntN(10))
			if j+20 < s.RubyPerRepo {
				fmt.Fprintf(&b, "      budget-gem-%04d (>= 1.0)\n", j+20)
			}
		}
		b.WriteString("\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n")
		for j := range 20 {
			fmt.Fprintf(&b, "  budget-gem-%04d\n", j)
		}
		if err := write(filepath.Join(repo, "Gemfile.lock"), []byte(b.String())); err != nil {
			return err
		}
		if err := write(filepath.Join(repo, "Gemfile"), []byte("source \"https://rubygems.org\"\ngem \"budget-gem-0000\"\ngroup :test do\n  gem \"budget-gem-0001\"\nend\n")); err != nil {
			return err
		}
	}
	for i := range s.Decoys {
		d := filepath.Join(dir, "docs", strconv.Itoa(i/100), strconv.Itoa(i))
		if err := write(filepath.Join(d, "README.md"), []byte("notes\n")); err != nil {
			return err
		}
	}
	return nil
}

func npmName(i int) string  { return fmt.Sprintf("budget-pkg-%05d", i) }
func pypiName(i int) string { return fmt.Sprintf("budget-py-%04d", i) }

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Source serves the advisories as the OSV bucket, CISA and Homebrew do.
type Source struct {
	mu      sync.Mutex
	recs    map[string]map[string]map[string]any // ecosystem -> ID -> record
	times   map[string]map[string]time.Time      // ecosystem -> ID -> time in modified_id.csv
	zips    map[string][]byte
	node    map[string]map[string]any
	changed int
	spec    Spec
}

var t0 = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// NewSource generates the advisories of s.
func NewSource(s Spec) *Source {
	src := &Source{recs: map[string]map[string]map[string]any{}, times: map[string]map[string]time.Time{}, zips: map[string][]byte{}, spec: s}
	r := rand.New(rand.NewPCG(3, 4))
	add := func(eco string, n int, name func(int) string, names int, typ string) {
		src.recs[eco], src.times[eco] = map[string]map[string]any{}, map[string]time.Time{}
		for i := range n {
			id := fmt.Sprintf("BUDGET-%s-%06d", eco, i)
			mod := t0.Add(-time.Duration(r.IntN(1e6)) * time.Second)
			// Most advisories are fixed in versions older than the ones
			// installed, as on a real machine: about 1 package in 50 is hit.
			src.recs[eco][id] = record(id, eco, name(r.IntN(names)), typ, fmt.Sprintf("1.%d.0", r.IntN(4)), mod)
			src.times[eco][id] = mod
		}
	}
	add("npm", s.NPMAdv, npmName, s.Names, "SEMVER")
	add("PyPI", s.PyPIAdv, pypiName, s.PyPIPerRepo*10, "ECOSYSTEM")
	add("Go", s.GoAdv, func(i int) string { return fmt.Sprintf("example.com/budget/m%04d", i) }, 2000, "SEMVER")
	add("crates.io", s.CratesAdv, func(i int) string { return fmt.Sprintf("budget-crate-%04d", i) }, 1000, "SEMVER")
	add("RubyGems", s.GemAdv, func(i int) string { return fmt.Sprintf("budget-gem-%04d", i) }, 1000, "ECOSYSTEM")
	// OSV's malicious extensions: the first two generated ones.
	src.recs["VSCode"], src.times["VSCode"] = map[string]map[string]any{}, map[string]time.Time{}
	for i := range 2 {
		id := fmt.Sprintf("MAL-2026-9%04d", i)
		src.recs["VSCode"][id] = map[string]any{"id": id, "modified": t0.Format(time.RFC3339),
			"affected": []any{map[string]any{"package": map[string]string{"ecosystem": "VSCode", "name": extName(i)}, "versions": []string{"1.0.0"}}}}
		src.times["VSCode"][id] = t0
	}
	for eco := range src.recs {
		src.zips[eco] = src.zip(eco)
	}
	// Node.js's list, and CPython's records among many other GIT ones.
	src.node = map[string]map[string]any{}
	for i := range s.NodeAdv {
		m := 18 + 2*r.IntN(5)
		src.node[fmt.Sprint(i+1)] = map[string]any{"cve": []string{fmt.Sprintf("CVE-2026-%06d", 900000+i)}, "severity": "high",
			"vulnerable": fmt.Sprintf("%d.x", m), "patched": fmt.Sprintf("^%d.%d.0", m, r.IntN(30))}
	}
	src.recs["GIT"], src.times["GIT"] = map[string]map[string]any{}, map[string]time.Time{}
	for i := range s.CPythonAdv {
		id := fmt.Sprintf("PSF-2026-%d", i+1)
		mod := t0.Add(-time.Duration(r.IntN(1e6)) * time.Second)
		var tags []string
		for minor := 10; minor <= 14; minor++ {
			for p := range r.IntN(15) {
				tags = append(tags, fmt.Sprintf("v3.%d.%d", minor, p))
			}
		}
		src.recs["GIT"][id] = map[string]any{"id": id, "modified": mod.Format(time.RFC3339), "aliases": []string{fmt.Sprintf("CVE-2026-%06d", 800000+i)},
			"affected": []any{map[string]any{"versions": tags, "ranges": []any{map[string]any{"type": "GIT", "repo": "https://github.com/python/cpython",
				"events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "0123456789abcdef0123456789abcdef01234567"}}}}}}}
		src.times["GIT"][id] = mod
	}
	return src
}

func record(id, eco, pkg, typ, fixed string, mod time.Time) map[string]any {
	return map[string]any{
		"id": id, "modified": mod.Format(time.RFC3339), "aliases": []string{"CVE-2026-" + id[len(id)-5:]},
		"database_specific": map[string]string{"severity": "HIGH"},
		"affected": []any{map[string]any{
			"package": map[string]string{"ecosystem": eco, "name": pkg},
			"ranges":  []any{map[string]any{"type": typ, "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": fixed}}}},
		}},
	}
}

func (s *Source) zip(eco string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, id := range sortedKeys(s.recs[eco]) {
		w, _ := zw.Create(id + ".json")
		json.NewEncoder(w).Encode(s.recs[eco][id])
	}
	zw.Close()
	return b.Bytes()
}

// Change modifies s.spec.Changed npm advisories, as a couple of hours of
// OSV would, for the incremental update.
func (s *Source) Change(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := sortedKeys(s.recs["npm"])
	for i := range s.spec.Changed {
		id := ids[(i*7919)%len(ids)]
		rec := s.recs["npm"][id]
		mod := at.Add(-time.Duration(i) * time.Second)
		rec["modified"] = mod.Format(time.RFC3339)
		s.times["npm"][id] = mod
	}
	s.changed += s.spec.Changed
}

// Publish adds a malware advisory of one version of an npm package.
func (s *Source) Publish(id, pkg, version string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recs["npm"][id] = map[string]any{"id": id, "modified": at.Format(time.RFC3339),
		"affected": []any{map[string]any{"package": map[string]string{"ecosystem": "npm", "name": pkg}, "versions": []string{version}}}}
	s.times["npm"][id] = at
	s.changed++
}

// Rework changes n npm advisories the way OSV can, for the tests that
// compare a scoped match with a full one: in turn it widens a range to
// every installed version, narrows one to none, withdraws one, moves one
// to another package and adds a new advisory that shares an alias with an
// old one. Each is modified at at.
func (s *Source) Rework(at time.Time, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := sortedKeys(s.recs["npm"])
	mod := at.Format(time.RFC3339)
	for i := range n {
		id := ids[(i*104729+17)%len(ids)]
		rec := s.recs["npm"][id]
		pkg := rec["affected"].([]any)[0].(map[string]any)["package"].(map[string]string)["name"]
		switch i % 5 {
		case 0:
			rec = record(id, "npm", pkg, "SEMVER", "9.0.0", at)
		case 1:
			rec = record(id, "npm", pkg, "SEMVER", "0.0.1", at)
		case 2:
			rec["withdrawn"], rec["modified"] = mod, mod
		case 3:
			rec = record(id, "npm", npmName((i*31)%s.spec.Installed), "SEMVER", "9.0.0", at)
		case 4:
			nid := fmt.Sprintf("BUDGET-npm-new-%04d", i)
			nr := record(nid, "npm", pkg, "SEMVER", "9.0.0", at)
			nr["aliases"] = rec["aliases"]
			s.recs["npm"][nid], s.times["npm"][nid] = nr, at
			continue
		}
		s.recs["npm"][id], s.times["npm"][id] = rec, at
	}
	s.changed += n
}

func (s *Source) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := r.URL.Path
	switch {
	case p == "/kev.json":
		json.NewEncoder(w).Encode(map[string]any{"dateReleased": t0, "count": 1, "vulnerabilities": []map[string]string{{
			"cveID": "CVE-2026-00001", "dateAdded": "2026-11-30", "dueDate": "2026-12-21", "knownRansomwareCampaignUse": "Unknown"}}})
	case p == "/vsm/RemovedPackages.md":
		// The third generated extension removed as malware, the fourth
		// for impersonation, and others never installed.
		fmt.Fprintf(w, "# History\n\n| Extension Identifier | Removal Date | Type |\n|---|---|---|\n| %s | 12/1/2026 | Malware |\n| %s | 11/2/2026\t| Impersonation |\n", extName(2), extName(3))
		for i := range 300 {
			fmt.Fprintf(w, "| removed.ext-%04d | 10/%d/2026 | Spam |\n", i, 1+i%28)
		}
		json.NewEncoder(w).Encode(s.node)
	case p == "/api/cask.json":
		fmt.Fprint(w, `[{"token":"budget-cask","version":"2.0","artifacts":[{"app":["Budget.app"]}]}]`)
	case p == "/published/pypi":
		fmt.Fprint(w, `<methodResponse><params><param><value><int>1</int></value></param></params></methodResponse>`)
	case p == "/published/go":
	case p == "/published/gems":
		fmt.Fprint(w, "[]")
	case p == "/releases.json":
		fmt.Fprint(w, `{"kind":"heedguard-releases","schema_version":1,"updated":"2026-12-01T00:00:00Z","latest":"0.1.0","withdrawn":[]}`)
	case p == "/eol/node.json":
		fmt.Fprint(w, `{"v24":{"start":"2025-05-06","lts":"2025-10-28","end":"2028-04-30"}}`)
	case p == "/eol/python.json":
		fmt.Fprint(w, `{"3.14":{"status":"bugfix","first_release":"2025-10-07","end_of_life":"2030-10"}}`)
	case p == "/eol/go.json":
		fmt.Fprint(w, `[{"version":"go1.27.5","stable":true},{"version":"go1.26.12","stable":true}]`)
	case p == "/node/main.tar.gz":
		raw := map[string]json.RawMessage{}
		for k, e := range s.node {
			raw[k], _ = json.Marshal(e)
		}
		w.Write(advisories.NodeArchive(raw))
	case p == "/sofa/macOS.json" || p == "/sofa/Safari.json":
		json.NewEncoder(w).Encode(s.sofa(strings.TrimSuffix(strings.TrimPrefix(p, "/sofa/"), ".json")))
	case p == "/brew.json":
		json.NewEncoder(w).Encode(map[string]any{"meta": map[string]any{"count": 1, "schema_version": "1.7.3"}, "advisories": map[string]any{
			"budget-formula": []any{map[string]any{"id": "BREW-budget-formula-CVE-2026-1", "modified": t0.Format(time.RFC3339), "schema_version": "1.7.3",
				"affected": []any{map[string]any{"package": map[string]string{"ecosystem": "Homebrew", "name": "budget-formula"},
					"ranges": []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "2.0"}}}}}}}}}})
	case p == "/v1/querybatch":
		// CPython's records, as OSV's query lists them.
		var vulns []map[string]any
		for id, rec := range s.recs["GIT"] {
			vulns = append(vulns, map[string]any{"id": id, "modified": rec["modified"]})
		}
		json.NewEncoder(w).Encode(map[string]any{"results": []any{map[string]any{"vulns": vulns}}})
	case strings.HasSuffix(p, "/all.zip"):
		z, ok := s.zips[strings.Trim(strings.TrimSuffix(p, "all.zip"), "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(z)
	case strings.HasSuffix(p, "/modified_id.csv"):
		eco := strings.Trim(strings.TrimSuffix(p, "modified_id.csv"), "/")
		data := s.csv(eco)
		var from, to int
		if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &from, &to); err != nil {
			w.Write(data)
			return
		}
		if from >= len(data) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		to = min(to, len(data)-1)
		w.Header().Set("ETag", fmt.Sprintf(`"%s-%d"`, eco, s.changed))
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(data[from : to+1])
	case strings.HasSuffix(p, ".json"):
		eco, id, _ := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(p, "/"), ".json"), "/")
		rec, ok := s.recs[eco][id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(rec)
	default:
		http.NotFound(w, r)
	}
}

func (s *Source) csv(eco string) []byte {
	ids := sortedKeys(s.times[eco])
	sort.SliceStable(ids, func(i, j int) bool { return s.times[eco][ids[i]].After(s.times[eco][ids[j]]) })
	var b strings.Builder
	for _, id := range ids {
		fmt.Fprintf(&b, "%s,%s\n", s.times[eco][id].Format(time.RFC3339), id)
	}
	return []byte(b.String())
}

// DirSize is the bytes of the files under dir.
func DirSize(dir string) (int64, error) {
	var n int64
	err := filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			fi, err := d.Info()
			if err != nil {
				return err
			}
			n += fi.Size()
		}
		return nil
	})
	return n, err
}

// sofa is a feed shaped as SOFA's: macOS with three major versions of 30
// releases, Safari with two, each fixing 100 CVEs.
func (s *Source) sofa(eco string) map[string]any {
	majors := map[string][]int{"macOS": {15, 26, 27}, "Safari": {26, 27}}[eco]
	var lines []any
	for _, m := range majors {
		var rels []any
		for i := 29; i >= 0; i-- {
			cves := map[string]any{}
			for c := range 100 {
				cves[fmt.Sprintf("CVE-2026-%06d", m*10000+i*100+c)] = map[string]any{}
			}
			rels = append(rels, map[string]any{"ProductVersion": fmt.Sprintf("%d.%d.%d", m, i/3, i%3),
				"ReleaseDate": "2026-01-01T00:00:00Z", "CVEs": cves})
		}
		lines = append(lines, map[string]any{"OSVersion": fmt.Sprint(m), "AppVersion": fmt.Sprint(m), "SecurityReleases": rels})
	}
	return map[string]any{"OSVersions": lines, "AppVersions": lines}
}
