package advisories

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func eventsOf(r *Record) string {
	var parts []string
	for _, rg := range r.Affected[0].Ranges {
		var evs []string
		for _, e := range rg.Events {
			switch {
			case e.Introduced != "":
				evs = append(evs, ">="+e.Introduced)
			case e.Fixed != "":
				evs = append(evs, "fixed "+e.Fixed)
			case e.LastAffected != "":
				evs = append(evs, "<="+e.LastAffected)
			case e.Limit != "":
				evs = append(evs, "limit "+e.Limit)
			}
		}
		parts = append(parts, strings.Join(evs, " "))
	}
	return strings.Join(parts, "; ")
}

func TestNodeRanges(t *testing.T) {
	for _, c := range []struct{ vuln, patched, want string }{
		{"22.x || 24.x", "^22.23.4 || ^24.22.1", ">=22.0.0 fixed 22.23.4; >=24.0.0 fixed 24.22.1"},
		// A line never patched ends with a limit: no fixed version.
		{"8.x || 4.x", "^8.1.4", ">=4.0.0 limit 5.0.0; >=8.0.0 fixed 8.1.4"},
		{"<4.9.0 || >=5.0.0 <5.12.0", "^4.9.0 || ^5.12.0", ">=0.0.0 fixed 4.9.0; >=5.0.0 fixed 5.12.0"},
		{">= 6.0.0", ">= 6.4.0", ">=6.0.0 fixed 6.4.0"},
		{"<=0.10.47", "", ">=0.0.0 limit 0.10.48"},
		// In patched a bare version is that release and the rest of its line.
		{"10.x", "10.15.3", ">=10.0.0 fixed 10.15.3"},
		{"12.13.x", "^12.13.5", ">=12.13.0 fixed 12.13.5"},
		{"^0.10.2", "", ">=0.10.2 limit 0.11.0"},
	} {
		r, ok := nodeRecord("7", nodeEntry{CVE: []string{"CVE-2026-1000"}, Vulnerable: c.vuln, Patched: c.patched, Severity: "medium"})
		if !ok {
			t.Errorf("%q / %q: refused", c.vuln, c.patched)
			continue
		}
		if got := eventsOf(r); got != c.want {
			t.Errorf("%q / %q:\n got %s\nwant %s", c.vuln, c.patched, got, c.want)
		}
		if r.ID != "NSWG-CORE-7" || r.DatabaseSpecific.Severity != "MODERATE" || r.Aliases[0] != "CVE-2026-1000" {
			t.Errorf("%+v", r)
		}
	}
	for _, c := range []nodeEntry{
		{Vulnerable: "22.x; id", Patched: ""},
		{Vulnerable: "*", Patched: ""},
		{Vulnerable: "22.x", Patched: "^22.0.0"}, // nothing left
		{Vulnerable: "", Patched: ""},
		{Vulnerable: "22.x", CVE: []string{"$(id)"}},
		{Vulnerable: strings.Repeat("1.x || ", 100) + "1.x"},
	} {
		if r, ok := nodeRecord("1", c); ok {
			t.Errorf("%+v accepted: %s", c, eventsOf(r))
		}
	}
	if _, ok := nodeRecord("1/../x", nodeEntry{Vulnerable: "1.x"}); ok {
		t.Error("bad key accepted")
	}
}

// fakeNode serves the repository's archive with an ETag.
type fakeNode struct {
	mu      sync.Mutex
	entries map[string]nodeEntry
	gets    int
}

func (f *fakeNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	raw := map[string]json.RawMessage{}
	for k, e := range f.entries {
		raw[k], _ = json.Marshal(e)
	}
	b := NodeArchive(raw)
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(b))
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	f.gets++
	w.Header().Set("ETag", etag)
	w.Write(b)
}

func TestNodeSource(t *testing.T) {
	e := newEnv(t)
	fn := &fakeNode{entries: map[string]nodeEntry{}}
	for i := range 10 {
		fn.entries[fmt.Sprint(i+1)] = nodeEntry{CVE: []string{fmt.Sprintf("CVE-2026-%d", 1000+i)}, Vulnerable: "22.x", Patched: "^22.23.4", Severity: "high"}
	}
	srv := httptest.NewServer(fn)
	t.Cleanup(srv.Close)
	e.u.NodeURL = srv.URL + "/main.tar.gz"
	run := func() Result {
		t.Helper()
		rs, err := e.u.Run(context.Background(), e.st, []string{Node}, RunID(e.now))
		for _, r := range rs {
			if r.Name == "nodejs" {
				if err != nil && r.Err == nil {
					t.Fatal(err)
				}
				return r
			}
		}
		t.Fatal("no nodejs result")
		return Result{}
	}
	r := run()
	if r.Mode != "full" || r.Records != 10 || r.RecordsChanged != 10 {
		t.Fatalf("%+v", r)
	}
	db := Open(e.st.Paths.Cache)
	recs, err := db.Lookup(Node, "node")
	if err != nil || len(recs) != 10 || eventsOf(recs[0]) != ">=22.0.0 fixed 22.23.4" {
		t.Fatalf("%d %v", len(recs), err)
	}
	if r = run(); r.Mode != "unchanged" || fn.gets != 1 {
		t.Fatalf("304: %+v", r)
	}

	// One entry changes: only it is news, the others keep their date.
	first := recs[0].Modified
	e.now = e.now.Add(time.Hour)
	fn.mu.Lock()
	fn.entries["3"] = nodeEntry{CVE: []string{"CVE-2026-1002"}, Vulnerable: "22.x || 24.x", Patched: "^22.23.4 || ^24.22.1"}
	fn.mu.Unlock()
	if r = run(); r.Mode != "full" || r.RecordsChanged != 1 || !r.NewestModified.Equal(e.now.UTC().Truncate(time.Second)) {
		t.Fatalf("change: %+v", r)
	}
	db = Open(e.st.Paths.Cache)
	if g, _ := db.Get(Node, "NSWG-CORE-1"); g == nil || !g.Modified.Equal(first) {
		t.Errorf("unchanged entry moved: %+v", g)
	}

	// A list that lost most of its entries is rejected and the copy kept.
	fn.mu.Lock()
	fn.entries = map[string]nodeEntry{"1": fn.entries["1"]}
	fn.mu.Unlock()
	if r = run(); r.Mode != "rejected" {
		t.Fatalf("shrunk list: %+v", r)
	}
	if recs, _ := Open(e.st.Paths.Cache).Lookup(Node, "node"); len(recs) != 10 {
		t.Errorf("copy not kept: %d", len(recs))
	}
}

func psf(id string, modified time.Time, tags ...string) map[string]any {
	return map[string]any{
		"id": id, "modified": modified.Format(time.RFC3339Nano), "aliases": []string{"CVE-2026-" + strings.TrimPrefix(id, "PSF-2026-")},
		"details": "free text",
		"affected": []any{map[string]any{
			"ranges":   []any{map[string]any{"type": "GIT", "repo": "https://github.com/python/cpython", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": "abc"}}}},
			"versions": tags,
		}},
	}
}

// cve is a CVE-* record that OSV made from the CVE list, with no PSF-*
// alias.
func cve(id string, modified time.Time, tags ...string) map[string]any {
	r := psf(id, modified, tags...)
	r["aliases"] = []string{}
	return r
}

func TestCPythonSource(t *testing.T) {
	e := newEnv(t)
	f := e.fake
	f.mu.Lock()
	add := func(r map[string]any) { f.recs[r["id"].(string)] = r }
	add(psf("PSF-2026-1", t0, "v3.12.0", "v3.12.1", "v3.12.2", "v3.13.0rc1", "v3.13.0", "v3.13.1"))
	p2 := psf("PSF-2026-2", t0, "v3.12.0", "v3.12.1", "v3.12.2", "v3.12.3", "v3.13.0", "v3.13.1", "v3.13.2")
	p2["aliases"] = []string{"CVE-2026-1002"}
	add(p2)
	// The CVE-* of a PSF-* record is the same advisory: not downloaded.
	add(cve("CVE-2026-1002", t0, "v3.12.0"))
	// A CVE-* with no PSF-* record is CPython's too.
	add(cve("CVE-2026-5050", t0, "v3.14.10"))
	// One that names no release: skipped, and not asked for again.
	add(cve("CVE-2026-7777", t0, "release-x"))
	// Not CPython's: another project's PSF record, and other GIT records.
	other := psf("PSF-2026-3", t0, "v1.0.0")
	other["affected"].([]any)[0].(map[string]any)["ranges"].([]any)[0].(map[string]any)["repo"] = "https://github.com/pypa/pip"
	add(other)
	add(map[string]any{"id": "CVE-2026-9", "modified": t0.Format(time.RFC3339Nano)})
	f.mu.Unlock()

	run := func() Result {
		t.Helper()
		e.fake.reset()
		rs, _ := e.u.Run(context.Background(), e.st, []string{CPython}, RunID(e.now))
		for _, r := range rs {
			if r.Name == "osv-CPython" {
				return r
			}
		}
		t.Fatal("no CPython result")
		return Result{}
	}
	r := run()
	if r.Err != nil || r.Mode != "full" || r.Records != 3 || r.RecordsSkipped != 1 {
		t.Fatalf("%+v", r)
	}
	if n := f.took("/GIT/"); n != 4 || f.took("/GIT/CVE-2026-1002.json") != 0 || f.took("/GIT/modified_id.csv") != 0 {
		t.Errorf("%d records fetched: %v", n, f.requests)
	}
	db := Open(e.st.Paths.Cache)
	r1, _ := db.Get(CPython, "PSF-2026-1")
	r2, _ := db.Get(CPython, "PSF-2026-2")
	// 3.12.3 is a release some record lists, past PSF-2026-1's last 3.12:
	// its fix. 3.13.2 is affected by PSF-2026-2, so not a fix of PSF-2026-1
	// … but it is a later release of the line, and not listed by it.
	if got := eventsOf(r1); got != ">=3.12.0 fixed 3.12.3; >=3.13.0 fixed 3.13.2" {
		t.Errorf("PSF-2026-1: %s", got)
	}
	// No later release known: closed at the last affected, without a fix.
	if got := eventsOf(r2); got != ">=3.12.0 <=3.12.3; >=3.13.0 <=3.13.2" {
		t.Errorf("PSF-2026-2: %s", got)
	}
	if v := r1.Affected[0].Versions; v[0] != "3.12.0" || len(v) != 6 {
		t.Errorf("versions %v", v)
	}
	if c, _ := db.Get(CPython, "CVE-2026-5050"); c == nil || eventsOf(c) != ">=3.14.10 <=3.14.10" {
		t.Errorf("CVE-2026-5050: %+v", c)
	}

	// Nothing changed: the query only.
	if r = run(); r.Mode != "unchanged" || f.took("/GIT/") != 0 {
		t.Fatalf("unchanged: %+v %v", r, f.requests)
	}

	// A new record listing 3.12.4 gives PSF-2026-2 a fix; a PSF-* record
	// for CVE-2026-5050 takes its place.
	e.now = e.now.Add(time.Hour)
	f.mu.Lock()
	add(psf("PSF-2026-4", t0.Add(time.Hour), "v3.12.4"))
	p5 := psf("PSF-2026-5", t0.Add(time.Hour), "v3.14.10")
	p5["aliases"] = []string{"CVE-2026-5050"}
	add(p5)
	f.mu.Unlock()
	if r = run(); r.Err != nil || r.Mode != "incremental" || r.Records != 4 || r.RecordsChanged != 2 {
		t.Fatalf("incremental: %+v", r)
	}
	db = Open(e.st.Paths.Cache)
	r2, _ = db.Get(CPython, "PSF-2026-2")
	if got := eventsOf(r2); got != ">=3.12.0 fixed 3.12.4; >=3.13.0 <=3.13.2" {
		t.Errorf("PSF-2026-2 after: %s", got)
	}
	if c, _ := db.Get(CPython, "CVE-2026-5050"); c != nil {
		t.Errorf("CVE-2026-5050 kept beside its PSF-* record")
	}
}

// The entries come from vuln/core in the repository's archive, not its
// index.json, which fell behind. Anything else in the archive is
// left out; an archive without vuln/core, or too large once uncompressed,
// is rejected.
func TestNodeArchive(t *testing.T) {
	entry := json.RawMessage(`{"cve":["CVE-2026-143942"],"vulnerable":"22.x","patched":"^22.24.0","severity":"high"}`)
	tarball := func(files map[string]string, typ byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		for name, body := range files {
			tw.WriteHeader(&tar.Header{Name: name, Typeflag: typ, Mode: 0o644, Size: int64(len(body)), Linkname: "/etc/passwd"})
			if typ == tar.TypeReg {
				tw.Write([]byte(body))
			}
		}
		tw.Close()
		zw.Close()
		return buf.Bytes()
	}
	recs, skipped, err := parseNode(NodeArchive(map[string]json.RawMessage{"227": entry, "228": json.RawMessage(`{`)}), nil)
	if err != nil || len(recs) != 1 || skipped != 1 || recs["NSWG-CORE-227"] == nil {
		t.Errorf("%d records, %d skipped, %v", len(recs), skipped, err)
	}
	for name, c := range map[string]struct {
		body    []byte
		records int
		fails   bool
	}{
		"index.json and other folders are not entries": {tarball(map[string]string{
			"r/vuln/core/index.json": `{"1":` + string(entry) + `}`, "r/vuln/npm/1.json": string(entry), "r/vuln/core/1.json": string(entry), "r/vuln/core/x/2.json": string(entry)}, tar.TypeReg), 1, false},
		"a link is not an entry": {tarball(map[string]string{"r/vuln/core/1.json": ""}, tar.TypeSymlink), 0, false},
		"no vuln/core":           {tarball(map[string]string{"r/README.md": "x"}, tar.TypeReg), 0, true},
		"not an archive":         {[]byte(`{"1":{}}`), 0, true},
		"too large":              {tarball(map[string]string{"r/vuln/core/1.json": strings.Repeat(" ", maxNodeArchive+1)}, tar.TypeReg), 0, true},
	} {
		recs, _, err := parseNode(c.body, nil)
		if (err != nil) != c.fails || len(recs) != c.records {
			t.Errorf("%s: %d records, %v", name, len(recs), err)
		}
	}
}
