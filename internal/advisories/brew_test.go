package advisories

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// fakeBrew serves advisories.json with an ETag.
type fakeBrew struct {
	mu       sync.Mutex
	recs     map[string][]map[string]any // formula -> records
	count    int                         // when not 0, the meta count served
	etag     string
	gets     int // 200 responses
	notMod   int // 304 responses
	rawExtra string
}

func (f *fakeBrew) add(formula, id string, modified time.Time, fixed string, upstream ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recs[formula] = append(f.recs[formula], map[string]any{
		"schema_version": "1.7.3", "id": id, "modified": modified, "published": modified, "upstream": upstream,
		"summary": "s", "details": "d", "references": []any{map[string]string{"type": "WEB", "url": "https://example.com"}},
		"affected": []any{map[string]any{
			"package":            map[string]string{"ecosystem": "Homebrew", "name": formula, "purl": "pkg:brew/" + formula},
			"ranges":             []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": fixed}}}},
			"ecosystem_specific": map[string]any{"fix": nil},
		}},
		"database_specific": map[string]any{"source": "matched"},
	})
	f.etag = ""
}

func (f *fakeBrew) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.etag == "" {
		f.etag = `"v` + time.Now().Format("150405.000000000") + `"`
	}
	if r.Header.Get("If-None-Match") == f.etag {
		f.notMod++
		w.WriteHeader(http.StatusNotModified)
		return
	}
	f.gets++
	n := 0
	for _, rs := range f.recs {
		n += len(rs)
	}
	if f.count != 0 {
		n = f.count
	}
	w.Header().Set("ETag", f.etag)
	out := io.Writer(w)
	if r.Header.Get("Accept-Encoding") == "gzip" {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		defer zw.Close()
		out = zw
	}
	json.NewEncoder(out).Encode(map[string]any{"meta": map[string]any{"count": n, "schema_version": "1.7.3"}, "advisories": f.recs})
}

func newBrewEnv(t *testing.T) (*env, *fakeBrew) {
	e := newEnv(t)
	fb := &fakeBrew{recs: map[string][]map[string]any{}}
	srv := httptest.NewServer(fb)
	t.Cleanup(srv.Close)
	e.u.HomebrewURL = srv.URL + "/api/advisories.json"
	return e, fb
}

func brewUpdate(t *testing.T, e *env) (Result, error) {
	t.Helper()
	rs, err := e.u.Run(context.Background(), e.st, []string{Homebrew}, RunID(e.now))
	for _, r := range rs {
		if r.Name == "homebrew" {
			return r, err
		}
	}
	t.Fatalf("no homebrew result in %+v", rs)
	return Result{}, err
}

func TestHomebrewSource(t *testing.T) {
	e, fb := newBrewEnv(t)
	for i := range 100 {
		fb.add("openssl@3", "BREW-openssl@3-CVE-2026-"+string(rune('a'+i%26))+string(rune('a'+i/26)), t0, "3.0.8", "CVE-2026-1000", "GHSA-aaaa-bbbb-cccc")
	}
	fb.add("libstdc++", "BREW-libstdc++-GHSA-x", t0.Add(time.Hour), "1.0")
	r, err := brewUpdate(t, e)
	if err != nil || r.Mode != "full" || r.Records != 101 || r.RecordsChanged != 101 || !r.NewestModified.Equal(t0.Add(time.Hour)) {
		t.Fatalf("%+v %v", r, err)
	}
	db := Open(e.st.Paths.Cache)
	recs, err := db.Lookup(Homebrew, "openssl@3")
	if err != nil || len(recs) != 100 {
		t.Fatalf("lookup: %d %v", len(recs), err)
	}
	if got := recs[0].Aliases; len(got) != 2 || got[0] != "CVE-2026-1000" {
		t.Errorf("upstream not kept as aliases: %v", got)
	}
	if g, _ := db.Get(Homebrew, "BREW-libstdc++-GHSA-x"); g == nil {
		t.Error("record with + not stored")
	}

	// Unchanged: one conditional request, nothing downloaded.
	r, err = brewUpdate(t, e)
	if err != nil || r.Mode != "unchanged" || r.Bytes != 0 || fb.gets != 1 || fb.notMod != 1 || r.Records != 101 {
		t.Fatalf("304: %+v %v gets %d", r, err, fb.gets)
	}

	// A new record: downloaded again, one change counted.
	e.now = e.now.Add(3 * time.Hour)
	fb.add("git", "BREW-git-CVE-2026-2", t0.Add(2*time.Hour), "2.50.0")
	if r, err = brewUpdate(t, e); err != nil || r.Mode != "full" || r.Records != 102 || r.RecordsChanged != 1 {
		t.Fatalf("new record: %+v %v", r, err)
	}
	log := e.log(t)
	last := log[len(log)-1].Sources
	if last[0].Name != "homebrew" || last[0].PhasesMS == nil {
		t.Errorf("log %+v", last)
	}
}

// A file with fewer advisories than the copy is rejected and the copy kept;
// one whose count does not match its records too.
func TestHomebrewRejects(t *testing.T) {
	e, fb := newBrewEnv(t)
	for i := range 200 {
		fb.add("node", "BREW-node-GHSA-"+string(rune('a'+i%26))+string(rune('a'+i/26)), t0, "22.0.0")
	}
	if _, err := brewUpdate(t, e); err != nil {
		t.Fatal(err)
	}
	fb.mu.Lock()
	all := fb.recs["node"]
	fb.recs["node"] = all[:150]
	fb.etag = ""
	fb.mu.Unlock()
	r, err := brewUpdate(t, e)
	if err == nil || r.Mode != "rejected" {
		t.Fatalf("fewer records accepted: %+v", r)
	}
	if recs, _ := Open(e.st.Paths.Cache).Lookup(Homebrew, "node"); len(recs) != 200 {
		t.Errorf("copy not kept: %d", len(recs))
	}

	// Every record back, and one more, but a count that does not match.
	fb.mu.Lock()
	fb.recs["node"] = all
	fb.mu.Unlock()
	fb.add("node", "BREW-node-GHSA-new", t0, "22.0.0")
	fb.mu.Lock()
	fb.count = 999
	fb.mu.Unlock()
	if r, err := brewUpdate(t, e); err == nil || r.Mode != "rejected" {
		t.Fatalf("wrong count accepted: %+v", r)
	}
}

func TestHomebrewRecordChecks(t *testing.T) {
	ok := brewRecord{Record: Record{ID: "BREW-a-CVE-1", Modified: t0, Affected: []Affected{{Package: Package{Ecosystem: Homebrew, Name: "a"}}}}, Upstream: []string{"CVE-1"}}
	if _, good := brewToRecord(&ok, "a"); !good {
		t.Fatal("valid record refused")
	}
	for name, mut := range map[string]func(*brewRecord){
		"id not BREW":     func(b *brewRecord) { b.ID = "GHSA-x" },
		"id with slash":   func(b *brewRecord) { b.ID = "BREW-a/b-1" },
		"bad upstream":    func(b *brewRecord) { b.Upstream = []string{"CVE 1; rm"} },
		"other formula":   func(b *brewRecord) { b.Affected[0].Package.Name = "b" },
		"other ecosystem": func(b *brewRecord) { b.Affected[0].Package.Ecosystem = "npm" },
		"no affected":     func(b *brewRecord) { b.Affected = nil },
	} {
		b := ok
		b.Affected = []Affected{ok.Affected[0]}
		mut(&b)
		if _, good := brewToRecord(&b, "a"); good {
			t.Errorf("%s accepted", name)
		}
	}
}

// An answer without the last records, from a cache some minutes behind,
// keeps the copy without an error; one hours behind is rejected.
func TestHomebrewKeepsTheNewerCopy(t *testing.T) {
	for _, x := range []struct {
		behind time.Duration
		mode   string
	}{{13 * time.Minute, "unchanged"}, {3 * time.Hour, "rejected"}} {
		e, fb := newBrewEnv(t)
		for i := range 200 {
			fb.add("node", "BREW-node-GHSA-"+string(rune('a'+i%26))+string(rune('a'+i/26)), t0, "22.0.0")
		}
		fb.mu.Lock()
		before := map[string][]map[string]any{"node": fb.recs["node"]}
		fb.mu.Unlock()
		e.now = e.now.Add(4 * time.Hour)
		fb.add("git", "BREW-git-CVE-2026-2", t0.Add(x.behind), "2.50.0")
		if _, err := brewUpdate(t, e); err != nil {
			t.Fatal(err)
		}
		fb.mu.Lock()
		fb.recs, fb.etag = before, ""
		fb.mu.Unlock()
		r, err := brewUpdate(t, e)
		if r.Mode != x.mode || (err != nil) != (x.mode == "rejected") {
			t.Errorf("%v behind: %s, %v", x.behind, r.Mode, err)
		}
		if g, _ := Open(e.st.Paths.Cache).Get(Homebrew, "BREW-git-CVE-2026-2"); g == nil {
			t.Errorf("%v behind: the newer copy was lost", x.behind)
		}
	}
}
