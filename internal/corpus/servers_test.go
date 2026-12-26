package corpus

// Servers of the corpus: the package databases of container images
// pinned by digest, read with the parsers and the grouping a scan uses,
// and matched against a copy of their distributions' advisories.

import (
	"bytes"
	"compress/bzip2"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/remote"
	engine "github.com/heedguard/heedguard/internal/scan"
)

var serversDir = filepath.Join(corpusDir, "servers")

// serverAliases are the folders of testdata/corpus/servers with an image.
func serverAliases(t *testing.T) []string {
	t.Helper()
	ents, err := os.ReadDir(serversDir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if _, err := os.Stat(filepath.Join(serversDir, e.Name(), "image")); e.IsDir() && err == nil {
			out = append(out, e.Name())
		}
	}
	return out
}

// serverImage is the image a server was captured from, pinned by digest.
func serverImage(t *testing.T, alias string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(serversDir, alias, "image"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// serverInput reads every server of the corpus as a scan does.
func serverInput(t *testing.T) engine.Input {
	t.Helper()
	var in engine.Input
	collectServers(t, &in)
	return in
}

// collectServers adds the corpus's servers to an input as a scan does:
// the sections remote.Inventory would get over SSH, internal/inventory's
// parsers and scan's grouping by the name advisories use.
func collectServers(t *testing.T, in *engine.Input) {
	t.Helper()
	sections := map[string]map[string][]byte{}
	aliases := serverAliases(t)
	for _, a := range aliases {
		secs := map[string][]byte{}
		for _, name := range []string{"os-release", "dpkg", "rpm", "apk"} {
			b, err := os.ReadFile(filepath.Join(serversDir, a, name))
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			secs[name] = b
		}
		sections[a] = secs
	}
	old := engine.ReadServer
	defer func() { engine.ReadServer = old }()
	engine.ReadServer = func(_ context.Context, alias string) (*inventory.Result, *inventory.Distro, *remote.Error) {
		r, d := inventory.Server(sections[alias])
		return r, d, nil
	}
	in.CollectServers(context.Background(), aliases, time.Now)
	for _, s := range in.Servers {
		if s.Status != "ok" || s.Rejected > 0 {
			t.Fatalf("server %s: %s %s, %d rejected", s.ID, s.Status, s.Error, s.Rejected)
		}
		if _, ok := advisories.DistroRelease(s.Ecosystem); !ok {
			if _, ok := advisories.UbuntuRelease(s.Ecosystem); !ok {
				t.Fatalf("server %s: no advisories for %q", s.ID, s.Ecosystem)
			}
		}
	}
}

// serverPackages are the servers' packages as the match takes them.
func serverPackages(in engine.Input) []match.Package {
	var out []match.Package
	for _, p := range in.Packages {
		out = append(out, match.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Location: p.Path,
			Relation: p.Entry.Relation, Scope: p.Entry.Scope, Machine: p.Machine})
	}
	return out
}

// serverEcosystems are the release ecosystems of the corpus's servers.
func serverEcosystems(in engine.Input) []string {
	var out []string
	for _, s := range in.Servers {
		if !slices.Contains(out, s.Ecosystem) {
			out = append(out, s.Ecosystem)
		}
	}
	sort.Strings(out)
	return out
}

// distroFile is where a distribution's records are kept: its name, with
// no spaces.
func distroFile(base string) string {
	return filepath.Join(corpusDir, "advisories", "servers", strings.ReplaceAll(base, " ", "_")+".json")
}

// ovalFile is where an Ubuntu release's cut OVAL is kept, uncompressed;
// the .bz2 next to it is what the updater is served.
func ovalFile(codename string) string {
	return filepath.Join(corpusDir, "advisories", "servers", "com.ubuntu."+codename+".usn.oval.xml")
}

// distroSnapshot reads the distributions' records and Ubuntu's OVAL kept
// with the corpus: records by distribution ("Debian"), OVAL by codename.
func distroSnapshot(t *testing.T, ecos []string) (map[string][]*advisories.Record, map[string][]byte) {
	t.Helper()
	recs, ovals := map[string][]*advisories.Record{}, map[string][]byte{}
	for _, eco := range ecos {
		if codename, ok := advisories.UbuntuRelease(eco); ok {
			plain, err := os.ReadFile(ovalFile(codename))
			if err != nil {
				t.Fatal(err)
			}
			bz, err := os.ReadFile(ovalFile(codename) + ".bz2")
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(bzip2.NewReader(bytes.NewReader(bz)))
			if err != nil || !bytes.Equal(got, plain) {
				t.Fatalf("%s.bz2 is not the .xml next to it: run bzip2 -kf on it (%v)", ovalFile(codename), err)
			}
			ovals[codename] = bz
			continue
		}
		base, _ := advisories.DistroRelease(eco)
		if _, ok := recs[base]; ok {
			continue
		}
		b, err := os.ReadFile(distroFile(base))
		if err != nil {
			t.Fatal(err)
		}
		var rs []*advisories.Record
		if err := json.Unmarshal(b, &rs); err != nil {
			t.Fatal(err)
		}
		recs[base] = rs
	}
	return recs, ovals
}

// refreshDistros rewrites the servers' advisory snapshot: from osv.dev,
// every record that names one of a server's packages in its release, cut
// to that release; from Canonical, each Ubuntu release's OVAL cut to the
// notices that test an installed package.
func refreshDistros(t *testing.T, in engine.Input) {
	t.Helper()
	type key struct{ eco, name string }
	var keys []key
	binaries := map[string]map[string]bool{} // Ubuntu codename -> binaries
	seenKey := map[key]bool{}
	for _, p := range in.Packages {
		if codename, ok := advisories.UbuntuRelease(p.Ecosystem); ok {
			if binaries[codename] == nil {
				binaries[codename] = map[string]bool{}
			}
			binaries[codename][p.Name] = true
			continue
		}
		// The releases that fill a release's gaps are read for its
		// packages too.
		for _, eco := range append([]string{p.Ecosystem}, advisories.CompanionsOf(p.Ecosystem)...) {
			if strings.Contains(eco, " CVE:") {
				continue // CVEs without a fix, from the distribution itself: not in osv.dev
			}
			k := key{eco, p.Name}
			if !seenKey[k] {
				seenKey[k] = true
				keys = append(keys, k)
			}
		}
	}
	got := make([][]*advisories.Record, len(keys))
	parallel(len(keys), func(i int) { got[i] = osvQuery(t, keys[i].eco, keys[i].name, "") })
	byBase := map[string]map[string]*advisories.Record{}
	for i, k := range keys {
		base, _ := advisories.DistroRelease(k.eco)
		if byBase[base] == nil {
			byBase[base] = map[string]*advisories.Record{}
		}
		for _, r := range got[i] {
			r.Affected = slices.DeleteFunc(r.Affected, func(a advisories.Affected) bool { return a.Package.Ecosystem != k.eco })
			if old := byBase[base][r.ID]; old != nil {
				for _, a := range r.Affected {
					if !slices.ContainsFunc(old.Affected, func(b advisories.Affected) bool { return b.Package == a.Package }) {
						old.Affected = append(old.Affected, a)
					}
				}
				continue
			}
			byBase[base][r.ID] = r
		}
	}
	for base, m := range byBase {
		var rs []*advisories.Record
		for _, r := range m {
			sort.Slice(r.Affected, func(i, j int) bool { return r.Affected[i].Package.Name < r.Affected[j].Package.Name })
			rs = append(rs, r)
		}
		sort.Slice(rs, func(i, j int) bool { return rs[i].ID < rs[j].ID })
		b, _ := json.MarshalIndent(rs, "", " ")
		os.MkdirAll(filepath.Dir(distroFile(base)), 0o755)
		if err := os.WriteFile(distroFile(base), append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for codename, bins := range binaries {
		resp, err := client.Get(advisories.DefaultUbuntuOVALBase + "/com.ubuntu." + codename + ".usn.oval.xml.bz2")
		if err != nil {
			t.Fatal(err)
		}
		full, err := io.ReadAll(bzip2.NewReader(resp.Body))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("OVAL %s: HTTP %d %v", codename, resp.StatusCode, err)
		}
		cut, err := cutOVAL(full, bins)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ovalFile(codename), cut, 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("bzip2", "-kf", ovalFile(codename)).CombinedOutput(); err != nil {
			t.Fatalf("bzip2: %v %s", err, out)
		}
	}
}

// parallel runs f(0..n-1), eight at a time.
func parallel(n int, f func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			f(i)
		}()
	}
	wg.Wait()
}

// ovalElement is one child of a section of an OVAL file (a definition, a
// test, an object, a state or a variable), as raw bytes with what it
// references and the names and values it holds.
type ovalElement struct {
	raw    []byte
	id     string
	class  string
	refs   []string
	values []string
}

// cutOVAL keeps the patch definitions of an OVAL file that test one of
// the installed binaries, with everything they reference, and the
// inventory definitions. Each element is copied byte for byte.
func cutOVAL(full []byte, installed map[string]bool) ([]byte, error) {
	dec := xml.NewDecoder(bytes.NewReader(full))
	var (
		head     []byte // up to the first section
		sections []string
		children = map[string][]*ovalElement{}
		byID     = map[string]*ovalElement{}
		depth    int
		cur      *ovalElement
		curStart int64
		text     *strings.Builder
		section  string
		secStart int64
		whole    = map[string][]byte{} // sections copied as they are
	)
	cut := map[string]bool{"definitions": true, "tests": true, "objects": true, "states": true, "variables": true}
	for {
		off := dec.InputOffset()
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch tk := tok.(type) {
		case xml.StartElement:
			depth++
			switch depth {
			case 2:
				if head == nil {
					head = full[:off]
				}
				section, secStart = tk.Name.Local, off
				sections = append(sections, section)
			case 3:
				if !cut[section] {
					break
				}
				cur, curStart = &ovalElement{}, off
				for _, a := range tk.Attr {
					switch a.Name.Local {
					case "id":
						cur.id = a.Value
					case "class":
						cur.class = a.Value
					}
				}
			}
			if cur != nil {
				for _, a := range tk.Attr {
					if strings.HasSuffix(a.Name.Local, "_ref") {
						cur.refs = append(cur.refs, a.Value)
					}
				}
				if tk.Name.Local == "name" || tk.Name.Local == "value" {
					text = &strings.Builder{}
				}
			}
		case xml.CharData:
			if text != nil {
				text.Write(tk)
			}
		case xml.EndElement:
			if text != nil {
				cur.values = append(cur.values, strings.TrimSpace(text.String()))
				text = nil
			}
			if depth == 3 && cur != nil {
				cur.raw = full[curStart:dec.InputOffset()]
				children[section] = append(children[section], cur)
				byID[cur.id] = cur
				cur = nil
			}
			if depth == 2 && !cut[section] {
				whole[section] = full[secStart:dec.InputOffset()]
			}
			depth--
		}
	}
	// The closure of what each definition references.
	closure := func(e *ovalElement) []*ovalElement {
		var out []*ovalElement
		seen := map[string]bool{}
		stack := []*ovalElement{e}
		for len(stack) > 0 {
			x := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seen[x.id] {
				continue
			}
			seen[x.id] = true
			out = append(out, x)
			for _, r := range x.refs {
				if y := byID[r]; y != nil {
					stack = append(stack, y)
				}
			}
		}
		return out
	}
	keep := map[string]bool{}
	for _, d := range children["definitions"] {
		cl := closure(d)
		tests := d.class == "inventory"
		for _, x := range cl {
			if x == d {
				continue
			}
			for _, v := range x.values {
				tests = tests || installed[v]
			}
		}
		if tests {
			for _, x := range cl {
				keep[x.id] = true
			}
		}
	}
	var out bytes.Buffer
	out.Write(head)
	for _, s := range sections {
		if !cut[s] {
			out.WriteString("\n  ")
			out.Write(whole[s])
			continue
		}
		out.WriteString("\n  <" + s + ">")
		for _, e := range children[s] {
			if keep[e.id] {
				out.WriteString("\n    ")
				out.Write(e.raw)
			}
		}
		out.WriteString("\n  </" + s + ">")
	}
	out.WriteString("\n</oval_definitions>\n")
	return out.Bytes(), nil
}

// serverOracle compares the servers' detections with osv.dev and grype.
//
// osv.dev is asked for each package version of a release it carries
// (Debian, Alpine, Rocky Linux and AlmaLinux): a record it says affects
// the version and that has a fix in the release is a false negative if
// the engine misses it, and fails the test. A record without a fix is
// not a finding, and is only counted. Ubuntu's notices come from
// Canonical's OVAL, which osv.dev does not carry: grype covers them.
//
// grype scans the same images, pinned by digest, with its own database.
// Its differences are printed for someone to look at.
func serverOracle(t *testing.T, in engine.Input, res match.Result) {
	t.Helper()
	// What the engine found, by machine, package and version.
	engine := map[string][]string{}
	byMachine := map[string][]string{}
	for _, d := range detections(t, res) {
		machine, _, ok := strings.Cut(d.file, ":")
		if !ok {
			continue
		}
		k := machine + " " + d.pkg + " " + d.version
		engine[k] = append(engine[k], d.aliases...)
		byMachine[machine] = append(byMachine[machine], d.aliases...)
	}

	type query struct{ machine, eco, name, version string }
	var qs []query
	seen := map[query]bool{}
	for _, p := range in.Packages {
		if _, ok := advisories.DistroRelease(p.Ecosystem); !ok {
			continue
		}
		q := query{p.Machine, p.Ecosystem, p.Name, p.Version}
		if !seen[q] {
			seen[q] = true
			qs = append(qs, q)
		}
	}
	got := make([][]*advisories.Record, len(qs))
	parallel(len(qs), func(i int) { got[i] = osvQuery(t, qs[i].eco, qs[i].name, qs[i].version) })
	misses, unfixed, only := 0, 0, 0
	for i, q := range qs {
		k := q.machine + " " + q.name + " " + q.version
		var oracle []string
		for _, r := range got[i] {
			ids := append([]string{r.ID}, r.Aliases...)
			ids = append(ids, r.Upstream...)
			oracle = append(oracle, ids...)
			fixed := slices.ContainsFunc(r.Affected, func(a advisories.Affected) bool {
				return a.Package.Ecosystem == q.eco && advisories.Normalize(q.eco, a.Package.Name) == advisories.Normalize(q.eco, q.name) && slices.ContainsFunc(a.Ranges, func(rg advisories.Range) bool {
					return slices.ContainsFunc(rg.Events, func(e advisories.Event) bool { return e.Fixed != "" })
				})
			})
			switch {
			case !fixed:
				unfixed++
			case !overlaps(engine[k], ids):
				t.Errorf("FALSE NEGATIVE: osv.dev says %s (%s) is affected by %s, fixed in the release; the engine misses it", k, q.eco, r.ID)
				misses++
			}
		}
		for _, a := range uniq(engine[k]) {
			if !strings.HasPrefix(a, "CVE-") && !overlaps(oracle, []string{a}) {
				t.Logf("only the engine: %s %s", k, a)
				only++
			}
		}
	}
	t.Logf("osv.dev servers: %d package versions, %d false negatives, %d records without a fix in the release, %d only the engine", len(qs), misses, unfixed, only)

	bin, err := exec.LookPath("grype")
	if err != nil {
		t.Log("grype is not installed: servers skipped (brew install grype)")
		return
	}
	for _, alias := range serverAliases(t) {
		out, err := exec.Command(bin, serverImage(t, alias), "--platform", "linux/amd64", "-o", "json", "-q").Output()
		if err != nil {
			t.Errorf("grype %s: %v", alias, err)
			continue
		}
		var doc struct {
			Matches []struct {
				Vulnerability struct {
					ID  string `json:"id"`
					Fix struct {
						State string `json:"state"`
					} `json:"fix"`
				} `json:"vulnerability"`
				Related []struct {
					ID string `json:"id"`
				} `json:"relatedVulnerabilities"`
				Artifact struct {
					Name    string `json:"name"`
					Version string `json:"version"`
				} `json:"artifact"`
			} `json:"matches"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("grype %s output: %v", alias, err)
		}
		var grype []string
		diff, noFix := 0, 0
		for _, m := range doc.Matches {
			ids := []string{m.Vulnerability.ID}
			for _, r := range m.Related {
				ids = append(ids, r.ID)
			}
			grype = append(grype, ids...)
			if m.Vulnerability.Fix.State != "fixed" {
				noFix++
				continue
			}
			if !overlaps(byMachine[alias], ids) {
				t.Logf("only grype: %s %s %s %s", alias, m.Artifact.Name, m.Artifact.Version, strings.Join(uniq(ids), "|"))
				diff++
			}
		}
		for _, a := range uniq(byMachine[alias]) {
			if strings.HasPrefix(a, "CVE-") && !slices.Contains(grype, a) {
				t.Logf("only the engine: %s %s", alias, a)
				diff++
			}
		}
		t.Logf("grype %s: %d matches, %d without a fix, %d differences to look at", alias, len(doc.Matches), noFix, diff)
	}
}
