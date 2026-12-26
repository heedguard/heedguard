package corpus

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
)

// TestOracle compares the engine with independent matchers over the corpus:
// osv.dev's API, which matches on the server with its own
// code, and grype, from another family with another database. osv-scanner
// is not used: it shares osv-scalibr's version comparison with the engine.
//
// It needs the network and runs only with HEEDGUARD_ORACLE=1. Only the
// corpus's synthetic package names and versions are sent, never a real
// inventory. With HEEDGUARD_ORACLE_UPDATE=1 it also rewrites the advisory
// snapshot in testdata/corpus/advisories; then run TestCorpus with -update.
//
// A package version that osv.dev says is affected and the engine misses is
// a false negative and fails the test. Every other difference is printed
// for someone to look at.
func TestOracle(t *testing.T) {
	if os.Getenv("HEEDGUARD_ORACLE") != "1" {
		t.Skip("set HEEDGUARD_ORACLE=1 to query osv.dev and grype")
	}
	_, pkgs := inventoryCorpus(t)
	servers := serverInput(t)
	if os.Getenv("HEEDGUARD_ORACLE_UPDATE") == "1" {
		refreshDistros(t, servers)
	}
	// Editor extensions keep their fixed snapshot: OSV files Open VSX's
	// under a variant of the ecosystem, which its query does not mix in.
	oracled := func(eco string) bool { return eco != advisories.VSCode && slices.Contains(advisories.Ecosystems, eco) }
	type key struct{ eco, name string }
	names := map[key]bool{}
	for _, p := range pkgs {
		if oracled(p.Ecosystem) {
			names[key{p.Ecosystem, p.Name}] = true
		}
	}

	// Every current record of every corpus package, from osv.dev.
	fresh := map[string][]*advisories.Record{}
	seen := map[string]bool{}
	for k := range names {
		for _, r := range osvQuery(t, k.eco, k.name, "") {
			if !seen[k.eco+r.ID] {
				seen[k.eco+r.ID] = true
				fresh[k.eco] = append(fresh[k.eco], r)
			}
		}
	}
	for eco := range fresh {
		sort.Slice(fresh[eco], func(i, j int) bool { return fresh[eco][i].ID < fresh[eco][j].ID })
	}
	if os.Getenv("HEEDGUARD_ORACLE_UPDATE") == "1" {
		for _, eco := range advisories.Ecosystems {
			if !oracled(eco) {
				continue
			}
			recs := fresh[eco]
			if recs == nil {
				recs = []*advisories.Record{}
			}
			b, _ := json.MarshalIndent(recs, "", " ")
			if err := os.WriteFile(filepath.Join(corpusDir, "advisories", eco+".json"), append(b, '\n'), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		t.Log("snapshot rewritten: run go test ./internal/corpus -run TestCorpus -update and review the diff")
	}

	fresh[advisories.VSCode] = snapshot(t)[advisories.VSCode]
	_, res := scan(t, buildCache(t, fresh, brewSnapshot(t), distroSnapshotOf(t)))
	engine := map[string][]string{} // "eco name version" -> every ID and alias detected
	records := map[string][]detection{}
	for _, d := range detections(t, res) {
		if strings.Contains(d.file, ":") {
			continue // a server's: serverOracle
		}
		k := d.eco + " " + d.pkg + " " + d.version
		engine[k] = append(engine[k], d.aliases...)
		records[k] = append(records[k], d)
	}

	// osv.dev, per package version.
	misses := 0
	checked := map[string]bool{}
	for _, p := range pkgs {
		k := p.Ecosystem + " " + advisories.Normalize(p.Ecosystem, p.Name) + " " + p.Version
		if !oracled(p.Ecosystem) || checked[k] {
			continue
		}
		checked[k] = true
		var oracle []string // every ID and alias osv.dev returned
		for _, r := range osvQuery(t, p.Ecosystem, p.Name, p.Version) {
			ids := append([]string{r.ID}, r.Aliases...)
			oracle = append(oracle, ids...)
			if !overlaps(engine[k], ids) {
				t.Errorf("FALSE NEGATIVE: osv.dev says %s is affected by %s; the engine misses it", k, r.ID)
				misses++
			}
		}
		for _, d := range records[k] {
			if !overlaps(oracle, d.aliases) {
				t.Logf("only the engine: %s %s", k, d.id)
			}
		}
	}
	t.Logf("osv.dev: %d package versions, %d false negatives", len(checked), misses)

	grypeCompare(t, records)
	serverOracle(t, servers, res)
}

func overlaps(a, b []string) bool {
	for _, x := range b {
		if slices.Contains(a, x) {
			return true
		}
	}
	return false
}

func uniq(s []string) []string {
	s = slices.Clone(s)
	sort.Strings(s)
	return slices.Compact(s)
}

var client = &http.Client{Timeout: time.Minute}

// osvQuery asks osv.dev for the records of a package, of one version when
// version is set, following the pages.
func osvQuery(t *testing.T, eco, name, version string) []*advisories.Record {
	t.Helper()
	var out []*advisories.Record
	token := ""
	for range 50 {
		q := map[string]any{"package": map[string]string{"ecosystem": eco, "name": name}}
		if version != "" {
			q["version"] = version
		}
		if token != "" {
			q["page_token"] = token
		}
		body, _ := json.Marshal(q)
		resp, err := client.Post("https://api.osv.dev/v1/query", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			Vulns         []*advisories.Record `json:"vulns"`
			NextPageToken string               `json:"next_page_token"`
		}
		err = json.NewDecoder(resp.Body).Decode(&r)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("osv.dev %s %s %s: HTTP %d %v", eco, name, version, resp.StatusCode, err)
		}
		out = append(out, r.Vulns...)
		if token = r.NextPageToken; token == "" {
			return out
		}
	}
	t.Fatalf("osv.dev %s %s: too many pages", eco, name)
	return nil
}

// grypeCompare runs grype over the corpus when it is installed and prints
// every difference. grype has its own database, so its differences are for
// a person to investigate, not a failure.
func grypeCompare(t *testing.T, records map[string][]detection) {
	bin, err := exec.LookPath("grype")
	if err != nil {
		t.Log("grype is not installed: skipped (brew install grype)")
		return
	}
	root, _ := filepath.Abs(corpusDir)
	out, err := exec.Command(bin, "dir:"+root, "-o", "json", "-q").Output()
	if err != nil {
		t.Fatalf("grype: %v", err)
	}
	var doc struct {
		Matches []struct {
			Vulnerability struct {
				ID string `json:"id"`
			} `json:"vulnerability"`
			Related []struct {
				ID string `json:"id"`
			} `json:"relatedVulnerabilities"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Type    string `json:"type"`
			} `json:"artifact"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("grype output: %v", err)
	}
	ecos := map[string]string{"npm": "npm", "python": "PyPI", "go-module": "Go", "rust-crate": "crates.io", "gem": "RubyGems"}
	grype := map[string][]string{}
	for _, m := range doc.Matches {
		eco, ok := ecos[m.Artifact.Type]
		if !ok {
			continue
		}
		v := strings.TrimPrefix(m.Artifact.Version, "v")
		if eco == "RubyGems" {
			v, _, _ = strings.Cut(v, "-") // grype keeps the platform: 1.13.3-x86_64-darwin
		}
		k := eco + " " + advisories.Normalize(eco, m.Artifact.Name) + " " + v
		ids := []string{m.Vulnerability.ID}
		for _, r := range m.Related {
			ids = append(ids, r.ID)
		}
		grype[k] = append(grype[k], strings.Join(ids, "|"))
	}
	engine := map[string][]string{}
	for k, ds := range records {
		for _, d := range ds {
			engine[k] = append(engine[k], d.aliases...)
		}
	}
	diff := 0
	for k, vulns := range grype {
		for _, v := range uniq(vulns) {
			if !overlaps(engine[k], strings.Split(v, "|")) {
				t.Logf("only grype: %s %s", k, v)
				diff++
			}
		}
	}
	for k, ds := range records {
		var all []string
		for _, v := range grype[k] {
			all = append(all, strings.Split(v, "|")...)
		}
		for _, d := range ds {
			if !overlaps(all, d.aliases) {
				t.Logf("only the engine: %s %s %v", k, d.id, d.aliases[1:])
				diff++
			}
		}
	}
	t.Logf("grype: %d differences to look at", diff)
}
