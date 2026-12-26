package advisories

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
)

func cveJSON(id, updated, product string) string {
	return fmt.Sprintf(`{"cveMetadata":{"cveId":%q,"state":"PUBLISHED","datePublished":"2026-12-01T00:00:00Z","dateUpdated":%q},
"containers":{"cna":{"title":"free text","affected":[{"vendor":"acme","product":%q,"versions":[{"version":"0","lessThanOrEqual":"3.2","status":"affected"}]}],
"metrics":[{"cvssV3_1":{"baseScore":9.8,"baseSeverity":"whatever"}}]}}}`, id, updated, product)
}

type zipFile struct{ name, body string }

// zipOf writes a zip. With raw, each entry says its sizes before its data,
// as the inner archive of the list does; without it, after them.
func zipOf(t *testing.T, raw bool, files ...zipFile) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		if !raw {
			w, _ := zw.Create(f.name)
			io.WriteString(w, f.body)
			continue
		}
		one := zipOf(t, false, f)
		zr, err := zip.NewReader(bytes.NewReader(one), int64(len(one)))
		if err != nil {
			t.Fatal(err)
		}
		h := zr.File[0].FileHeader
		h.Flags &^= 8
		w, err := zw.CreateRaw(&h)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := zr.File[0].OpenRaw()
		io.Copy(w, r)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func cveArchive(t *testing.T, inner []byte) []byte {
	return zipOf(t, false, zipFile{"cves.zip", string(inner)})
}

// cveServer serves releases by the path after /download/.
type cveServer struct {
	*httptest.Server
	latest string
	files  map[string][]byte
	asked  []string
	// cut ends each response of the whole list after so many bytes.
	cut  int
	etag string
}

func newCVEServer(t *testing.T) *cveServer {
	s := &cveServer{files: map[string][]byte{}, etag: `"1"`}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest" {
			w.Header().Set("Location", "https://example.com/releases/tag/"+s.latest)
			w.WriteHeader(http.StatusFound)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/download/")
		s.asked = append(s.asked, name)
		b, ok := s.files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", s.etag)
		if s.cut > 0 && strings.HasSuffix(name, ".zip.zip") {
			w = &cutWriter{w, s.cut}
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
	}))
	t.Cleanup(s.Close)
	return s
}

type cutWriter struct {
	http.ResponseWriter
	left int
}

func (c *cutWriter) Write(p []byte) (int, error) {
	if len(p) >= c.left {
		c.ResponseWriter.Write(p[:c.left])
		c.ResponseWriter.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	c.left -= len(p)
	return c.ResponseWriter.Write(p)
}

func cveUpdater(t *testing.T, s *cveServer, now string) (*Updater, string) {
	cache := t.TempDir()
	u := NewUpdater(cache)
	u.CVEListBase, u.Client, u.MinCVEs, u.CVERetry = s.URL, s.Client(), 1, time.Millisecond
	at, err := time.Parse(time.RFC3339, now)
	if err != nil {
		t.Fatal(err)
	}
	u.Now = func() time.Time { return at }
	return u, cache
}

func product(t *testing.T, cache, id string) string {
	t.Helper()
	e, _, err := FindCVE(cache, id)
	if err != nil {
		t.Fatal(err)
	}
	if e == nil {
		return ""
	}
	return e.Products[0].Product
}

func TestCVEList(t *testing.T) {
	s := newCVEServer(t)
	u, cache := cveUpdater(t, s, "2026-12-20T12:00:00Z")
	ctx := context.Background()
	const day = "2026-12-20"
	inner := zipOf(t, true, zipFile{"cves/", ""}, zipFile{"cves/2026/1xxx/CVE-2026-1001.json", cveJSON("CVE-2026-1001", "2026-12-01T00:00:00Z", "one")},
		zipFile{"cves/2026/1xxx/CVE-2026-1002.json", cveJSON("CVE-2026-1002", "2026-12-02T00:00:00Z", "two")},
		zipFile{"cves/2026/1xxx/CVE-2026-1003.json", `{"broken`}, zipFile{"cves/delta.json", "{}"})
	s.latest = "cve_" + day + "_1100Z"
	s.files[s.latest+"/"+day+"_all_CVEs_at_midnight.zip.zip"] = cveArchive(t, inner)
	s.files[s.latest+"/"+day+"_delta_CVEs_at_1100Z.zip"] = zipOf(t, false,
		zipFile{"deltaCves/CVE-2026-1002.json", cveJSON("CVE-2026-1002", "2026-12-20T09:00:00Z", "two again")},
		zipFile{"deltaCves/CVE-2026-1004.json", cveJSON("CVE-2026-1004", "2026-12-20T10:00:00Z", "four")})

	// Without a copy, only a run that may download it all does.
	if r := u.SyncCVEList(ctx, false); r.Err != nil || r.Records != 0 || len(s.asked) != 0 {
		t.Fatalf("%+v %v", r, s.asked)
	}
	if _, have, err := FindCVE(cache, "CVE-2026-1001"); have || err != nil {
		t.Fatal(have, err)
	}
	r := u.SyncCVEList(ctx, true)
	if r.Err != nil || r.Mode != "full" || r.Records != 3 || r.RecordsSkipped != 1 {
		t.Fatalf("%+v", r)
	}
	for id, want := range map[string]string{"cve-2026-1001": "one", "CVE-2026-1002": "two again", "CVE-2026-1003": "", "CVE-2026-1004": "four"} {
		if got := product(t, cache, id); got != want {
			t.Errorf("%s: %q, want %q", id, got, want)
		}
	}
	// The same release: nothing to download.
	s.asked = nil
	if r := u.SyncCVEList(ctx, false); r.Err != nil || r.RecordsChanged != 0 || len(s.asked) != 0 {
		t.Fatalf("%+v %v", r, s.asked)
	}

	// Two days later: the rest of that day, the day between and today.
	u.Now = func() time.Time { return time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC) }
	s.latest = "cve_2026-12-22_0100Z"
	for i, f := range []string{"cve_2026-12-20_at_end_of_day/2026-12-20_delta_CVEs_at_end_of_day.zip",
		"cve_2026-12-21_at_end_of_day/2026-12-21_delta_CVEs_at_end_of_day.zip", "cve_2026-12-22_0100Z/2026-12-22_delta_CVEs_at_0100Z.zip"} {
		s.files[f] = zipOf(t, false, zipFile{"deltaCves/CVE-2026-1001.json", cveJSON("CVE-2026-1001", "2026-12-21T00:00:00Z", fmt.Sprint("day ", i))})
	}
	if r := u.SyncCVEList(ctx, false); r.Err != nil || r.Mode != "incremental" || r.Records != 3 || len(s.asked) != 3 {
		t.Fatalf("%+v %v", r, s.asked)
	}
	if got := product(t, cache, "CVE-2026-1001"); got != "day 2" {
		t.Error(got)
	}

	// A release before the copy's is refused.
	s.latest = "cve_2026-12-19_1100Z"
	if r := u.SyncCVEList(ctx, false); !errors.Is(r.Err, ErrRejected) {
		t.Errorf("%+v", r)
	}
	// Far behind, it needs the whole list again; the copy stays meanwhile.
	u.Now = func() time.Time { return time.Date(2027, 2, 1, 2, 0, 0, 0, time.UTC) }
	s.latest = "cve_2027-02-01_0100Z"
	if r := u.SyncCVEList(ctx, false); r.Err != nil || r.RecordsChanged != 0 || product(t, cache, "CVE-2026-1004") != "four" {
		t.Errorf("%+v", r)
	}
}

// The connection drops every few bytes: the download goes on where it was.
func TestCVEListResumes(t *testing.T) {
	s := newCVEServer(t)
	u, cache := cveUpdater(t, s, "2026-12-20T12:00:00Z")
	var files []zipFile
	for i := range 50 {
		id := fmt.Sprintf("CVE-2026-%d", 2000+i)
		files = append(files, zipFile{"cves/2026/2xxx/" + id + ".json", cveJSON(id, "2026-12-01T00:00:00Z", id)})
	}
	// After the day's end, the list is in the release of one of its hours.
	s.latest = "cve_2026-12-20_at_end_of_day"
	list := "cve_2026-12-20_2200Z/2026-12-20_all_CVEs_at_midnight.zip.zip"
	s.files[list] = cveArchive(t, zipOf(t, true, files...))
	s.files[s.latest+"/2026-12-20_delta_CVEs_at_end_of_day.zip"] = zipOf(t, false)
	s.cut = len(s.files[list])/5 + 1
	r := u.SyncCVEList(context.Background(), true)
	if r.Err != nil || r.Records != 50 || product(t, cache, "CVE-2026-2049") != "CVE-2026-2049" {
		t.Fatalf("%+v", r)
	}
	if n := strings.Count(strings.Join(s.asked, " "), list); n != 5 {
		t.Errorf("%d requests", n)
	}
}

// What is damaged, cut or short never replaces the copy, and the whole list
// is not asked for again until a day later.
func TestCVEListRefuses(t *testing.T) {
	good := zipOf(t, true, zipFile{"cves/CVE-2026-1001.json", cveJSON("CVE-2026-1001", "2026-12-01T00:00:00Z", "one")})
	damaged := bytes.Clone(good)
	damaged[14]++ // the entry's checksum
	for name, body := range map[string][]byte{
		"checksum": cveArchive(t, damaged),
		"cut":      cveArchive(t, good[:len(good)/2]),
		"form":     zipOf(t, false, zipFile{"other.zip", string(good)}),
		"future":   cveArchive(t, zipOf(t, true, zipFile{"cves/CVE-2026-1001.json", cveJSON("CVE-2026-1001", "2027-12-01T00:00:00Z", "one")})),
		"empty":    cveArchive(t, zipOf(t, true, zipFile{"cves/", ""})),
	} {
		t.Run(name, func(t *testing.T) {
			s := newCVEServer(t)
			u, cache := cveUpdater(t, s, "2026-12-20T12:00:00Z")
			s.latest = "cve_2026-12-20_1100Z"
			s.files[s.latest+"/2026-12-20_all_CVEs_at_midnight.zip.zip"] = body
			if r := u.SyncCVEList(context.Background(), true); r.Err == nil {
				t.Fatalf("%+v", r)
			}
			if _, have, _ := FindCVE(cache, "CVE-2026-1001"); have {
				t.Error("it was kept")
			}
			if _, err := os.Stat(filepath.Join(cache, cveListDir+newSuffix)); !errors.Is(err, os.ErrNotExist) {
				t.Error("a partial copy was left")
			}
			s.asked = nil
			if r := u.SyncCVEList(context.Background(), true); r.Err != nil || len(s.asked) != 0 {
				t.Errorf("asked again at once: %+v %v", r, s.asked)
			}
			u.Now = func() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }
			if u.SyncCVEList(context.Background(), true); len(s.asked) == 0 {
				t.Error("not asked again a day later")
			}
		})
	}
}

func TestParseCVE(t *testing.T) {
	parse := func(containers string) *contract.CVEInfo {
		return parseCVE("CVE-2026-1", []byte(`{"cveMetadata":{"cveId":"CVE-2026-1","state":"PUBLISHED","datePublished":"2026-12-01T00:00:00"},"containers":`+containers+`}`))
	}
	affected := func(s string) []contract.CVEProduct {
		t.Helper()
		e := parse(`{"cna":{"affected":[` + s + `]}}`)
		if e == nil {
			t.Fatal("not parsed", s)
		}
		return e.Products
	}
	for in, want := range map[string]contract.CVEProduct{
		`{"vendor":"v","product":"p","versions":[{"version":"1.2","status":"affected"}]}`:                                                   {Vendor: "v", Product: "p", Versions: []string{"1.2"}},
		`{"vendor":"n/a","product":"p","versions":[{"version":"2.0","lessThan":"2.15","status":"affected"}]}`:                               {Product: "p", Versions: []string{">= 2.0, < 2.15"}},
		`{"product":"p","versions":[{"version":"unspecified","lessThan":"2.15","status":"affected"}]}`:                                      {Product: "p", Versions: []string{"< 2.15"}},
		`{"product":"p","versions":[{"version":"3.0","lessThan":"*","status":"affected"},{"version":"2","status":"unaffected"}]}`:           {Product: "p", Versions: []string{">= 3.0"}},
		`{"product":"p","versions":[{"version":"0","lessThan":"*","status":"affected"}]}`:                                                   {Product: "p", AllVersions: true},
		`{"product":"p","defaultStatus":"affected"}`:                                                                                        {Product: "p", AllVersions: true},
		`{"product":"p","defaultStatus":"affected","versions":[{"version":"6.1","status":"unaffected"}]}`:                                   {Product: "p", MoreVersions: true},
		`{"packageName":"p","versions":[{"version":"n/a","status":"affected"}]}`:                                                            {Product: "p", MoreVersions: true},
		`{"product":"p","versions":[{"version":"abc","lessThan":"def","versionType":"git","status":"affected"}]}`:                           {Product: "p", MoreVersions: true},
		`{"product":"p","versions":[{"version":"1","lessThan":"3","status":"affected","changes":[{"at":"2","status":"unaffected"}]}]}`:      {Product: "p", MoreVersions: true},
		`{"product":"p","versions":[{"version":"1\u202e2","status":"affected"},{"version":"$(id)","status":"affected"}]}`:                   {Product: "p", MoreVersions: true},
		`{"vendor":"a\u202eb\u0007\n c","product":"<b>p</b>","versions":[{"version":"1","status":"affected"}]}`:                             {Vendor: "ab c", Product: "<b>p</b>", Versions: []string{"1"}},
		`{"product":"` + strings.Repeat("x", 200) + `","versions":[{"version":"1","status":"affected"}]}`:                                   {Product: strings.Repeat("x", 79) + "…", Versions: []string{"1"}},
		`{"product":"p","versions":[{"version":"1","status":"affected"}]},{"product":"p","versions":[{"version":"2","status":"affected"}]}`: {Product: "p", Versions: []string{"1", "2"}},
	} {
		if got := affected(in); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
			t.Errorf("%s\n got %+v\nwant %+v", in, got, want)
		}
	}
	for _, in := range []string{`{"product":"p","defaultStatus":"unaffected"}`, `{"product":"p","versions":[{"version":"1","status":"unaffected"}]}`, `{"product":"n/a"}`} {
		if got := affected(in); len(got) != 0 {
			t.Errorf("%s: %+v", in, got)
		}
	}
	var many []string
	for i := range 8 {
		many = append(many, fmt.Sprintf(`{"product":"p%d","versions":[{"version":"1","status":"affected"}]}`, i))
	}
	if e := parse(`{"cna":{"affected":[` + strings.Join(many, ",") + `]}}`); len(e.Products) != 5 || e.MoreProducts != 3 {
		t.Errorf("%+v", e)
	}
	// The severity is the score's, of the newest CVSS; another authority
	// completes the record.
	e := parse(`{"cna":{},"adp":[{"metrics":[{"cvssV3_1":{"baseScore":9.8}},{"cvssV4_0":{"baseScore":6.9,"baseSeverity":"CRITICAL"}}],"affected":[{"product":"p","defaultStatus":"affected"}]}]}`)
	if e.Severity != "MODERATE" || e.Score != 6.9 || len(e.Products) != 1 || e.Published.IsZero() {
		t.Errorf("%+v", e)
	}
	if e := parse(`{"cna":{"metrics":[{"cvssV3_1":{"baseScore":99}}]}}`); e.Severity != "" || e.Score != 0 {
		t.Errorf("%+v", e)
	}
	rejected := parseCVE("CVE-2026-1", []byte(`{"cveMetadata":{"cveId":"CVE-2026-1","state":"REJECTED"},"containers":{"cna":{}}}`))
	if rejected == nil || !rejected.Rejected {
		t.Errorf("%+v", rejected)
	}
	if parseCVE("CVE-2026-2", []byte(cveJSON("CVE-2026-1", "", "p"))) != nil {
		t.Error("the record of another CVE was taken")
	}
	// Nothing of the free text is kept.
	b, _ := json.Marshal(parseCVE("CVE-2026-1", []byte(cveJSON("CVE-2026-1", "", "p"))))
	if bytes.Contains(b, []byte("free text")) || cveLineID(b) != "CVE-2026-1" {
		t.Errorf("%s", b)
	}
}
