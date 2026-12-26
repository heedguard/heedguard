package advisories

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

var t0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// fakeOSV serves one ecosystem the way the OSV bucket does: all.zip,
// modified_id.csv with ranges and ETags, single records, and KEV.
type fakeOSV struct {
	mu        sync.Mutex
	recs      map[string]map[string]any // ID -> record as served
	csvTimes  map[string]time.Time      // ID -> time listed in modified_id.csv
	csvExtra  string                    // raw lines put on top of the index
	staleCSV  string                    // if set, served instead of the index
	kev       []map[string]string
	kevDate   time.Time
	kevCount  int // overrides the declared count when not 0
	requests  []string
	csvChunks int
	// csvQueries are the queries of the change index requests.
	csvQueries []string
}

func newFake() *fakeOSV {
	return &fakeOSV{recs: map[string]map[string]any{}, csvTimes: map[string]time.Time{}, kevDate: t0}
}

func (f *fakeOSV) put(id, pkg string, modified time.Time, fixed string) {
	f.putListed(id, pkg, modified, modified, fixed)
}

// putListed serves a record whose own modified time differs from the time
// the change index lists, as when it changes again while the index is read.
func (f *fakeOSV) putListed(id, pkg string, listed, modified time.Time, fixed string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recs[id] = map[string]any{
		"id": id, "modified": modified.Format(time.RFC3339Nano), "aliases": []string{"CVE-2026-" + strconv.Itoa(1000+len(f.recs))},
		"summary": "free text that is not kept",
		"affected": []any{map[string]any{
			"package": map[string]string{"ecosystem": "npm", "name": pkg},
			"ranges":  []any{map[string]any{"type": "SEMVER", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": fixed}}}},
		}},
	}
	f.csvTimes[id] = listed
}

func (f *fakeOSV) csv() []byte {
	if f.staleCSV != "" {
		return []byte(f.staleCSV)
	}
	ids := make([]string, 0, len(f.csvTimes))
	for id := range f.csvTimes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := f.csvTimes[ids[i]], f.csvTimes[ids[j]]
		if !a.Equal(b) {
			return a.After(b)
		}
		return ids[i] < ids[j]
	})
	var b strings.Builder
	b.WriteString(f.csvExtra)
	for _, id := range ids {
		fmt.Fprintf(&b, "%s,%s\n", f.csvTimes[id].Format(time.RFC3339Nano), id)
	}
	return []byte(b.String())
}

func (f *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.URL.Path)
	switch p := r.URL.Path; {
	case p == "/kev.json":
		if ims := r.Header.Get("If-Modified-Since"); ims == f.kevDate.Format(http.TimeFormat) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		count := len(f.kev)
		if f.kevCount != 0 {
			count = f.kevCount
		}
		w.Header().Set("Last-Modified", f.kevDate.Format(http.TimeFormat))
		json.NewEncoder(w).Encode(map[string]any{"dateReleased": f.kevDate, "count": count, "vulnerabilities": f.kev})
	case p == "/v1/querybatch":
		// The records filed against CPython's repository, as OSV's query
		// lists them: IDs and modified times.
		var vulns []map[string]any
		for id, rec := range f.recs {
			if onCPython(rec) {
				vulns = append(vulns, map[string]any{"id": id, "modified": rec["modified"]})
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"results": []any{map[string]any{"vulns": vulns}}})
	case strings.HasSuffix(p, "/all.zip"):
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for id, rec := range f.recs {
			e, _ := zw.Create(id + ".json")
			json.NewEncoder(e).Encode(rec)
		}
		zw.Close()
		w.Write(buf.Bytes())
	case strings.HasSuffix(p, "/modified_id.csv"):
		f.csvChunks++
		f.csvQueries = append(f.csvQueries, r.URL.RawQuery)
		data := f.csv()
		etag := fmt.Sprintf(`"%x"`, len(data)) + strconv.Itoa(int(data[0]))
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		var from, to int
		fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &from, &to)
		if from >= len(data) {
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		to = min(to, len(data)-1)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, len(data)))
		w.WriteHeader(http.StatusPartialContent)
		w.Write(data[from : to+1])
	case strings.Count(p, "/") == 2 && strings.HasSuffix(p, ".json"):
		rec, ok := f.recs[strings.TrimSuffix(p[strings.LastIndexByte(p, '/')+1:], ".json")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		json.NewEncoder(w).Encode(rec)
	default:
		http.NotFound(w, r)
	}
}

// onCPython reports whether a served record has a GIT range on CPython's
// repository.
func onCPython(rec map[string]any) bool {
	aff, _ := rec["affected"].([]any)
	for _, a := range aff {
		rs, _ := a.(map[string]any)["ranges"].([]any)
		for _, r := range rs {
			if r.(map[string]any)["repo"] == cpythonRepo {
				return true
			}
		}
	}
	return false
}

func (f *fakeOSV) took(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, p := range f.requests {
		if strings.HasPrefix(p, prefix) {
			n++
		}
	}
	return n
}

func (f *fakeOSV) reset() {
	f.mu.Lock()
	f.requests, f.csvChunks, f.csvQueries = nil, 0, nil
	f.mu.Unlock()
}

type env struct {
	fake *fakeOSV
	u    *Updater
	st   *store.Store
	now  time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "data"), Config: filepath.Join(dir, "data"), Cache: filepath.Join(dir, "cache")})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{fake: newFake(), st: st, now: t0.Add(time.Hour)}
	srv := httptest.NewServer(e.fake)
	t.Cleanup(srv.Close)
	e.u = NewUpdater(st.Paths.Cache)
	e.u.OSVBase, e.u.KEVURL, e.u.Client = srv.URL, srv.URL+"/kev.json", srv.Client()
	e.u.OSVQueryURL = srv.URL + "/v1/querybatch"
	e.u.Now = func() time.Time { return e.now }
	e.u.CSVChunk = 64 // several range requests even for a short index
	e.fake.kev = []map[string]string{{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"}}
	return e
}

func (e *env) update(t *testing.T) (map[string]Result, error) {
	t.Helper()
	e.fake.reset()
	rs, err := e.u.Run(context.Background(), e.st, []string{"npm"}, RunID(e.now))
	out := map[string]Result{}
	for _, r := range rs {
		out[r.Name] = r
	}
	return out, err
}

func (e *env) lookup(t *testing.T, pkg string) []string {
	t.Helper()
	recs, err := Open(e.st.Paths.Cache).Lookup("npm", pkg)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		fixed := r.Affected[0].Ranges[0].Events[1].Fixed
		out = append(out, r.ID+"@"+fixed)
	}
	return out
}

func (e *env) state(t *testing.T) contract.State {
	t.Helper()
	var s contract.State
	if err := e.st.ReadJSON(store.StateFile, contract.KindState, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *env) log(t *testing.T) []contract.Activity {
	t.Helper()
	lines, err := e.st.ReadActivity(e.now.Local().Format("2006-01-02"))
	if err != nil {
		t.Fatal(err)
	}
	var out []contract.Activity
	for _, l := range lines {
		var a contract.Activity
		if err := json.Unmarshal(l, &a); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	return out
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("%s = %v, want %v", what, got, want)
	}
}

func TestFullThenIncremental(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "left-pad", t0, "1.0.1")
	e.fake.put("GHSA-bbbb", "left-pad", t0.Add(-time.Hour), "1.0.2")
	e.fake.put("GHSA-cccc", "chalk", t0.Add(-2*time.Hour), "5.0.0")

	rs, err := e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "first mode", rs["osv-npm"].Mode, "full")
	eq(t, "records", rs["osv-npm"].Records, 3)
	if rs["osv-npm"].Bytes == 0 || rs["kev"].Bytes == 0 {
		t.Fatalf("bytes not counted: %d %d", rs["osv-npm"].Bytes, rs["kev"].Bytes)
	}
	eq(t, "kev mode", rs["kev"].Mode, "full")
	eq(t, "left-pad", e.lookup(t, "left-pad"), []string{"GHSA-aaaa@1.0.1", "GHSA-bbbb@1.0.2"})

	// Unchanged: one conditional request answered with 304.
	rs, err = e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	rs, err = e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "unchanged mode", rs["osv-npm"].Mode, "unchanged")
	eq(t, "index requests when unchanged", e.fake.csvChunks, 1)
	eq(t, "kev when unchanged", rs["kev"].Mode, "unchanged")

	// One record changed, one new, and one renamed package.
	e.now = e.now.Add(2 * time.Hour)
	e.fake.put("GHSA-bbbb", "left-pad", t0.Add(time.Hour), "1.0.3")
	e.fake.put("GHSA-dddd", "chalk", t0.Add(time.Hour+time.Minute), "5.1.0")
	e.fake.put("GHSA-cccc", "kleur", t0.Add(time.Hour+2*time.Minute), "4.0.0")
	rs, err = e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	r := rs["osv-npm"]
	eq(t, "mode", r.Mode, "incremental")
	eq(t, "changed", r.RecordsChanged, 3)
	eq(t, "records", r.Records, 4)
	eq(t, "single records fetched", e.fake.took("/npm/GHSA-"), 3)
	eq(t, "dump downloads", e.fake.took("/npm/all.zip"), 0)
	eq(t, "left-pad", e.lookup(t, "left-pad"), []string{"GHSA-aaaa@1.0.1", "GHSA-bbbb@1.0.3"})
	eq(t, "chalk", e.lookup(t, "chalk"), []string{"GHSA-dddd@5.1.0"})
	eq(t, "kleur", e.lookup(t, "kleur"), []string{"GHSA-cccc@4.0.0"})

	s := e.state(t)
	eq(t, "watermarks", len(s.AdvisoryWatermarks), 2)
	eq(t, "npm watermark", s.AdvisoryWatermarks[0].Records, 4)
	if s.LastUpdateAt == nil {
		t.Fatal("last_update_at not set")
	}
	log := e.log(t)
	eq(t, "log lines", len(log), 4)
	eq(t, "logged mode", log[3].Sources[0].Mode, "incremental")
	for _, ph := range []string{"change_index", "fetch", "read", "write"} {
		if _, ok := log[3].Sources[0].PhasesMS[ph]; !ok {
			t.Errorf("phase %s not logged: %v", ph, log[3].Sources[0].PhasesMS)
		}
	}
	for _, ph := range []string{"download", "parse_write", "write"} {
		if _, ok := log[0].Sources[0].PhasesMS[ph]; !ok {
			t.Errorf("full download phase %s not logged: %v", ph, log[0].Sources[0].PhasesMS)
		}
	}
}

func TestTiesAtTheCursor(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "a", t0, "1.0.0")
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	// A second record published with exactly the cursor's time: it must be
	// fetched, and the one already held must not.
	e.fake.put("GHSA-bbbb", "b", t0, "2.0.0")
	rs, err := e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "changed", rs["osv-npm"].RecordsChanged, 1)
	eq(t, "changed IDs", rs["osv-npm"].Changed, []string{"GHSA-bbbb"})
	eq(t, "fetched", e.fake.took("/npm/GHSA-"), 1)
	db := Open(e.st.Paths.Cache)
	if r, err := db.Get("npm", "GHSA-bbbb"); err != nil || r == nil || r.ID != "GHSA-bbbb" {
		t.Errorf("Get: %v %v", r, err)
	}
	if r, err := db.Get("npm", "GHSA-none"); err != nil || r != nil {
		t.Errorf("Get missing: %v %v", r, err)
	}
	if _, err := db.Get("PyPI", "PYSEC-1"); err != ErrNotDownloaded {
		t.Errorf("Get not downloaded: %v", err)
	}
	eq(t, "b", e.lookup(t, "b"), []string{"GHSA-bbbb@2.0.0"})
	// And nothing on the next run.
	rs, _ = e.update(t)
	eq(t, "after the tie", rs["osv-npm"].Mode, "unchanged")
}

func TestRecordsModifiedTwice(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "a", t0, "1.0.0")
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	// Changed twice between two updates: fetched once, latest content.
	e.fake.put("GHSA-aaaa", "a", t0.Add(time.Minute), "1.0.1")
	e.fake.put("GHSA-aaaa", "a", t0.Add(2*time.Minute), "1.0.2")
	// Changed again while the index was read: the index lists it at +3m,
	// the record says +10m.
	e.fake.putListed("GHSA-bbbb", "b", t0.Add(3*time.Minute), t0.Add(10*time.Minute), "2.0.1")
	rs, err := e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "changed", rs["osv-npm"].RecordsChanged, 2)
	eq(t, "a", e.lookup(t, "a"), []string{"GHSA-aaaa@1.0.2"})

	// A record listed between the two times must still be seen: the cursor
	// follows the index (+3m), not the newest record (+10m).
	e.fake.put("GHSA-cccc", "c", t0.Add(5*time.Minute), "3.0.0")
	e.fake.put("GHSA-bbbb", "b", t0.Add(10*time.Minute), "2.0.1")
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	eq(t, "c", e.lookup(t, "c"), []string{"GHSA-cccc@3.0.0"})
}

// A change index older than the copy comes from a cache that has not
// caught up: not an integrity failure. Nothing is taken from it, the
// advisory date does not move and the next run, with the index caught up,
// brings what changed.
func TestStaleIndexIsNotAFailure(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "a", t0, "1.0.0")
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	before := e.state(t)
	e.now = e.now.Add(2 * time.Hour)
	e.fake.put("GHSA-bbbb", "b", t0.Add(time.Hour), "2.0.0")
	e.fake.staleCSV = t0.Add(-time.Hour).Format(time.RFC3339) + ",GHSA-old\n"
	rs, err := e.update(t)
	if err != nil {
		t.Fatalf("a stale index failed the update: %v", err)
	}
	eq(t, "mode", rs["osv-npm"].Mode, "stale_index")
	eq(t, "nothing fetched", e.fake.took("/npm/GHSA-"), 0)
	after := e.state(t)
	eq(t, "watermarks kept", after.AdvisoryWatermarks, before.AdvisoryWatermarks)
	eq(t, "advisory date kept", after.LastUpdateAt.Equal(*before.LastUpdateAt), true)
	log := e.log(t)
	last := log[len(log)-1].Sources[0]
	eq(t, "logged mode", last.Mode, "stale_index")
	eq(t, "no error logged", last.Error, "")
	eq(t, "copy kept", e.lookup(t, "b"), []string(nil))

	e.fake.staleCSV = ""
	e.now = e.now.Add(2 * time.Hour)
	rs, err = e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "caught up", rs["osv-npm"].Mode, "incremental")
	eq(t, "new record", e.lookup(t, "b"), []string{"GHSA-bbbb@2.0.0"})
	eq(t, "advisory date moves", e.state(t).LastUpdateAt.Equal(e.now.UTC()), true)
}

// The change index is asked for with a query of its own, the same for every
// chunk of one read: the bucket's edge cache ignores Cache-Control in the
// request but not a new URL.
func TestChangeIndexSkipsTheCache(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "a", t0, "1.0.0")
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		e.fake.put(fmt.Sprintf("GHSA-c%03d", i), "c", t0.Add(time.Duration(i+1)*time.Minute), "1.0.0")
	}
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	e.fake.mu.Lock()
	qs := slices.Clone(e.fake.csvQueries)
	e.fake.mu.Unlock()
	if len(qs) < 2 {
		t.Fatalf("the index was read in %d requests; the test needs several", len(qs))
	}
	for _, q := range qs {
		if !strings.HasPrefix(q, "nocache=") || q != qs[0] {
			t.Fatalf("queries %q: each read needs one query of its own", qs)
		}
	}
}

func TestFullDownloadWithFewerRecordsIsRejected(t *testing.T) {
	e := newEnv(t)
	for i := range 200 {
		e.fake.put(fmt.Sprintf("GHSA-%04d", i), "p"+strconv.Itoa(i), t0.Add(-time.Duration(i)*time.Minute), "1.0.0")
	}
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	// Someone empties the cache and the server now serves a cut copy.
	os.RemoveAll(cacheDir(e.st.Paths.Cache))
	for i := 100; i < 200; i++ {
		delete(e.fake.recs, fmt.Sprintf("GHSA-%04d", i))
		delete(e.fake.csvTimes, fmt.Sprintf("GHSA-%04d", i))
	}
	rs, err := e.update(t)
	if !errors.Is(err, ErrRejected) {
		t.Fatalf("err = %v", err)
	}
	eq(t, "mode", rs["osv-npm"].Mode, "rejected")
	if !strings.Contains(rs["osv-npm"].Err.Error(), "dropped from 200 to 100") {
		t.Fatal(rs["osv-npm"].Err)
	}
	eq(t, "watermark kept", e.state(t).AdvisoryWatermarks[0].Records, 200)
}

// A source that retires records in bulk is not frozen for ever: a moderate
// drop is accepted once it lasts a day, and starts again if it goes on
// falling.
func TestADropThatLastsIsAccepted(t *testing.T) {
	e := newEnv(t)
	for i := range 200 {
		e.fake.put(fmt.Sprintf("GHSA-%04d", i), "p"+strconv.Itoa(i), t0.Add(-time.Duration(i)*time.Minute), "1.0.0")
	}
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	remove := func(from, to int) {
		for i := from; i < to; i++ {
			delete(e.fake.recs, fmt.Sprintf("GHSA-%04d", i))
			delete(e.fake.csvTimes, fmt.Sprintf("GHSA-%04d", i))
		}
	}
	step := func(what string, after time.Duration, mode string, records int) {
		t.Helper()
		e.now = e.now.Add(after)
		os.RemoveAll(cacheDir(e.st.Paths.Cache)) // a full download each time
		rs, err := e.update(t)
		if (mode == "rejected") != errors.Is(err, ErrRejected) {
			t.Fatalf("%s: %v", what, err)
		}
		eq(t, what, rs["osv-npm"].Mode, mode)
		w := findWatermark(e.state(t), "osv-npm")
		eq(t, what+": records", w.Records, records)
		eq(t, what+": drop kept", w.Drop != nil, mode == "rejected")
	}
	remove(192, 200)
	step("first seen", time.Hour, "rejected", 200)
	step("too soon", 23*time.Hour, "rejected", 200)
	remove(186, 192)
	step("still falling", 2*time.Hour, "rejected", 200)
	step("a day after the last fall", 24*time.Hour, "full", 186)
	remove(150, 186)
	step("too many", time.Hour, "rejected", 186)
	step("too many, however long", 30*24*time.Hour, "rejected", 186)
}

func TestKEVGoingBackIsRejected(t *testing.T) {
	e := newEnv(t)
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	e.fake.kevDate = t0.Add(-24 * time.Hour)
	rs, err := e.update(t)
	if !errors.Is(err, ErrRejected) {
		t.Fatalf("err = %v", err)
	}
	eq(t, "mode", rs["kev"].Mode, "rejected")
	e.fake.kevDate, e.fake.kevCount = t0.Add(time.Hour), 7
	rs, _ = e.update(t)
	eq(t, "count mismatch", rs["kev"].Mode, "rejected")
	kev, err := Open(e.st.Paths.Cache).KEV()
	if err != nil || !kev["CVE-2021-44228"].Ransomware {
		t.Fatalf("KEV copy: %v %v", kev, err)
	}
}

func TestFutureDatesAreLeftOut(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "a", t0, "1.0.0")
	e.fake.put("GHSA-ffff", "f", e.now.Add(48*time.Hour), "9.9.9")
	rs, err := e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "kept", rs["osv-npm"].Records, 1)
	eq(t, "skipped", rs["osv-npm"].RecordsSkipped, 1)
	// The future line on top of the index is skipped and does not move the
	// cursor: a later record is still picked up.
	e.fake.put("GHSA-bbbb", "b", t0.Add(time.Minute), "1.0.0")
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	eq(t, "b", e.lookup(t, "b"), []string{"GHSA-bbbb@1.0.0"})
	eq(t, "f", e.lookup(t, "f"), []string(nil))
}

func TestTooFarBehindDownloadsTheDump(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "a", t0, "1.0.0")
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		e.fake.put(fmt.Sprintf("GHSA-n%03d", i), "n", t0.Add(time.Duration(i+1)*time.Minute), "1.0.0")
	}
	e.u.MaxCSV = 256
	rs, err := e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "mode", rs["osv-npm"].Mode, "full")
	eq(t, "records", rs["osv-npm"].Records, 51)
}

func TestInvalidRecordsAndZipEntries(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "a", t0, "1.0.0")
	e.fake.put("GHSA-bad1", "b", t0, "1.0.0")
	e.fake.recs["GHSA-bad1"]["affected"] = []any{map[string]any{"package": map[string]string{"ecosystem": "npm", "name": "x\nrm -rf"}}}
	rs, err := e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "records", rs["osv-npm"].Records, 1)
	eq(t, "skipped", rs["osv-npm"].RecordsSkipped, 1)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("../escape.json")
	w.Write([]byte(`{}`))
	zw.Close()
	if _, err := e.u.writeZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), "npm", t.TempDir()); err == nil || !strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("path outside: %v", err)
	}
	buf.Reset()
	zw = zip.NewWriter(&buf)
	w, _ = zw.Create("GHSA-big.json")
	w.Write(bytes.Repeat([]byte(" "), 2048))
	zw.Close()
	e.u.MaxRecord = 1024
	if _, err := e.u.writeZip(bytes.NewReader(buf.Bytes()), int64(buf.Len()), "npm", t.TempDir()); err == nil || !strings.Contains(err.Error(), "over 1024 bytes") {
		t.Fatalf("big entry: %v", err)
	}
}

func TestPendingWriteIsRecovered(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "a", t0, "1.0.0")
	e.fake.put("GHSA-bbbb", "b", t0, "1.0.0")
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cacheDir(e.st.Paths.Cache), "npm")
	m, _ := readMeta(dir)
	m.Pending, m.Records = []string{"GHSA-bbbb"}, 1
	writeMeta(dir, m)
	writeGz(filepath.Join(dir, indexFile), map[string][]string{})
	rs, err := e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "records", rs["osv-npm"].Records, 2)
	eq(t, "b", e.lookup(t, "b"), []string{"GHSA-bbbb@1.0.0"})
}

func TestNewCacheFormatDownloadsAgain(t *testing.T) {
	e := newEnv(t)
	e.fake.put("GHSA-aaaa", "a", t0, "1.0.0")
	if _, err := e.update(t); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(cacheDir(e.st.Paths.Cache), formatFile), []byte("0\n"), 0o600)
	rs, err := e.update(t)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "mode", rs["osv-npm"].Mode, "full")
}

func TestNormalize(t *testing.T) {
	for _, c := range [][3]string{
		{"PyPI", "Django_REST.framework", "django-rest-framework"},
		{"PyPI", "zope..interface", "zope-interface"},
		{"npm", "@Scope/Name", "@Scope/Name"},
		{"Go", "golang.org/x/net", "golang.org/x/net"},
	} {
		eq(t, c[1], Normalize(c[0], c[1]), c[2])
	}
}

func TestUnknownEcosystemIsRefused(t *testing.T) {
	e := newEnv(t)
	if _, err := e.u.Run(context.Background(), e.st, []string{"../etc"}, "R-x"); err == nil {
		t.Fatal("accepted")
	}
}
