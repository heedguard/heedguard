package advisories

import (
	"compress/bzip2"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"testing"
	"time"
)

const pendingFixture = "testdata/oval/com.ubuntu.noble.cve.oval.xml"

// Only what has no fix is kept: packages whose test asks for no
// version, and kernels not paired with one.
func TestParsePendingOVAL(t *testing.T) {
	const eco = "Ubuntu CVE:noble"
	plain, err := os.ReadFile(pendingFixture)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(pendingFixture + ".bz2")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if unz, err := io.ReadAll(bzip2.NewReader(f)); err != nil || string(unz) != string(plain) {
		t.Fatalf("the .bz2 fixture is not the .xml one: run bzip2 -kf %s", pendingFixture)
	}
	recs, total, skipped, err := parsePendingOVAL(eco, "noble", strings.NewReader(string(plain)))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "total", total, 8)
	eq(t, "skipped", skipped, 2) // a bad package name and a bad ID
	got := map[string][]string{}
	for id, r := range recs {
		for _, a := range r.Affected {
			eq(t, "ecosystem", a.Package.Ecosystem, eco)
			eq(t, "events", a.Ranges[0].Events, []Event{{Introduced: "0"}})
			got[id] = append(got[id], a.Package.Name)
		}
	}
	generic := []string{"linux-running-6.8.0-generic", "linux-running-6.8.0-generic-64k"}
	eq(t, "pending", got, map[string][]string{
		"CVE-2026-0200": generic, "CVE-2026-0300": generic, "CVE-2026-0301": {"zlib1g"}, "CVE-2026-0302": {"zlib1g"},
	})
	r := recs["CVE-2026-0300"]
	eq(t, "priority", r.DatabaseSpecific.Severity, "HIGH")
	eq(t, "cvss", r.Severity[0].Type, "CVSS_V4")
	eq(t, "published", r.Published.Format(time.RFC3339), "2026-12-16T00:00:00Z")
	eq(t, "no cvss", len(recs["CVE-2026-0301"].Severity), 0)

	for name, body := range map[string]string{
		"no CVEs": "<oval_definitions/>", "broken": "<oval_definitions><definition",
		"another release": strings.ReplaceAll(string(plain), "com.ubuntu.noble", "com.ubuntu.jammy"),
		"a file of USNs":  `<oval_definitions><definition id="oval:com.ubuntu.noble:def:1" class="patch"/></oval_definitions>`,
	} {
		if _, _, _, err := parsePendingOVAL(eco, "noble", strings.NewReader(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A release's lookup has its pending CVEs too, but not those a notice
// names for the package; the count that must not drop is the file's.
func TestUbuntuPendingUpdate(t *testing.T) {
	const release, pending = "Ubuntu:noble", "Ubuntu CVE:noble"
	e := newEnv(t)
	etag := `"v1"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := os.ReadFile("testdata/oval/" + path.Base(r.URL.Path))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		w.Write(b)
	}))
	defer srv.Close()
	e.u.UbuntuOVALBase = srv.URL + "/oval"
	run := func() Result {
		t.Helper()
		rs, err := e.u.Run(context.Background(), e.st, []string{release, pending}, RunID(e.now))
		if err != nil {
			t.Fatal(err)
		}
		return rs[1]
	}
	r := run()
	eq(t, "name", r.Name, "cve-Ubuntu:noble")
	eq(t, "records", r.Records, 8)
	eq(t, "kernel", e.ids(t, release, "linux-running-6.8.0-generic"), []string{"CVE-2026-0300", "USN-8200-1"})
	eq(t, "package", e.ids(t, release, "zlib1g"), []string{"CVE-2026-0301", "CVE-2026-0302", "USN-8100-2"})
	db := Open(e.st.Paths.Cache)
	if err := db.Prefetch(release, []string{"zlib1g"}, nil); err != nil {
		t.Fatal(err)
	}
	recs, err := db.Lookup(release, "zlib1g")
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "in the release", recs[0].Affected[0].Package.Ecosystem, release)
	first := recs[0].Modified

	// Downloaded again without changes: the records keep their date.
	e.now = e.now.Add(time.Hour)
	eq(t, "unchanged", run().Mode, "unchanged")
	etag = `"v2"`
	r = run()
	eq(t, "mode", r.Mode, "full")
	eq(t, "changed", r.RecordsChanged, 0)
	recs, _ = Open(e.st.Paths.Cache).Lookup(release, "zlib1g")
	eq(t, "modified", recs[0].Modified, first)

	eq(t, "dir", ecoDir(pending), "Ubuntu_CVE_noble")
	eq(t, "companions", CompanionsOf(release), []string{pending})
	eq(t, "fills", BackfillFor(pending), []string{release})
	eq(t, "only fixed", db.OnlyFixed(release), false)
	eq(t, "without the copy", db.OnlyFixed("Ubuntu:jammy"), true)
	eq(t, "Debian", db.OnlyFixed("Debian:13"), false)
	if IsKnown("Ubuntu CVE:../noble") {
		t.Error("a path accepted as a release")
	}
}
