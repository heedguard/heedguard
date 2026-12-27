package advisories

import (
	"compress/bzip2"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const ovalFixture = "testdata/oval/com.ubuntu.noble.usn.oval.xml"

func TestParseOVAL(t *testing.T) {
	plain, err := os.ReadFile(ovalFixture)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(ovalFixture + ".bz2")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	unz, err := io.ReadAll(bzip2.NewReader(f))
	if err != nil || string(unz) != string(plain) {
		t.Fatalf("the .bz2 fixture is not the .xml one: run bzip2 -kf %s", ovalFixture)
	}

	recs, skipped, err := parseOVAL("Ubuntu:noble", "noble", strings.NewReader(string(plain)))
	if err != nil {
		t.Fatal(err)
	}
	// One names no package.
	eq(t, "skipped", skipped, 1)
	eq(t, "records", len(recs), 3)
	r := recs["USN-8093-1"]
	eq(t, "aliases", r.Aliases, []string{"CVE-2026-0001", "CVE-2026-3731"})
	eq(t, "severity", r.DatabaseSpecific.Severity, "MODERATE")
	eq(t, "published", r.Published.Format(time.RFC3339), "2026-08-19T08:15:33Z")
	eq(t, "packages", len(r.Affected), 2)
	for i, name := range []string{"libssh-4", "libssh-gcrypt-4"} {
		a := r.Affected[i]
		eq(t, "package", a.Package.Ecosystem+" "+a.Package.Name, "Ubuntu:noble "+name)
		eq(t, "fixed", a.Ranges[0].Events[1].Fixed, "0.10.6-2ubuntu0.1")
	}
	z := recs["USN-8100-2"]
	eq(t, "epoch", z.Affected[0].Package.Name+" "+z.Affected[0].Ranges[0].Events[1].Fixed, "zlib1g 1:1.3.dfsg-3.1ubuntu2.1")
	eq(t, "high", z.DatabaseSpecific.Severity, "HIGH")

	// The kernel notice tests the running kernel: one package per line
	// and flavour.
	k := recs["USN-8200-1"]
	var got []string
	for _, a := range k.Affected {
		got = append(got, a.Package.Name+" "+a.Ranges[0].Events[1].Fixed)
	}
	eq(t, "kernel", got, []string{"linux-running-6.8.0-generic 6.8.0-90", "linux-running-6.8.0-generic-64k 6.8.0-90", "linux-running-6.8.0-raspi 6.8.0-1040"})

	// Canonical's priority decides, but a high one with a critical score is
	// critical.
	for _, c := range []struct{ priority, scores, want string }{
		{"High", "9.9", "CRITICAL"},
		{"High", "5.0 9.0", "CRITICAL"},
		{"High", "8.9", "HIGH"},
		{"High", "", "HIGH"},
		{"High", "99 NaN Inf x", "HIGH"},
		{"Medium", "9.9", "MODERATE"},
		{"Low", "10.0", "LOW"},
		{"Critical", "7.0", "CRITICAL"},
	} {
		adv := "<severity>" + c.priority + "</severity>"
		for _, s := range strings.Fields(c.scores) {
			adv += `<cve priority="high" cvss_score="` + s + `">CVE-2026-0001</cve>`
		}
		doc := strings.Replace(string(plain), "<severity>Medium</severity>", adv, 1)
		recs, _, err := parseOVAL("Ubuntu:noble", "noble", strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		eq(t, c.priority+" "+c.scores, recs["USN-8093-1"].DatabaseSpecific.Severity, c.want)
	}

	// Another release's file, or one without notices, is rejected whole.
	if _, _, err := parseOVAL("Ubuntu:jammy", "jammy", strings.NewReader(string(plain))); err == nil || !strings.Contains(err.Error(), "not for jammy") {
		t.Errorf("another release: %v", err)
	}
	if _, _, err := parseOVAL("Ubuntu:noble", "noble", strings.NewReader("<oval_definitions/>")); err == nil {
		t.Error("no notices accepted")
	}
	if _, _, err := parseOVAL("Ubuntu:noble", "noble", strings.NewReader("<oval_definitions><definition")); err == nil {
		t.Error("broken XML accepted")
	}
}

func TestUbuntuUpdate(t *testing.T) {
	e := newEnv(t)
	body, err := os.ReadFile(ovalFixture + ".bz2")
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		paths []string
		etag  = `"v1"`
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.URL.Path)
		if r.URL.Path != "/oval/com.ubuntu.noble.usn.oval.xml.bz2" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		w.Write(body)
	}))
	defer srv.Close()
	e.u.UbuntuOVALBase = srv.URL + "/oval"

	run := func() Result {
		t.Helper()
		rs, err := e.u.Run(context.Background(), e.st, []string{"Ubuntu:noble"}, RunID(e.now))
		if err != nil {
			t.Fatal(err)
		}
		return rs[0]
	}
	r := run()
	eq(t, "name", r.Name, "usn-Ubuntu:noble")
	eq(t, "mode", r.Mode, "full")
	eq(t, "records", r.Records, 3)
	eq(t, "lookup", e.ids(t, "Ubuntu:noble", "libssh-gcrypt-4"), []string{"USN-8093-1"})

	e.now = e.now.Add(time.Hour)
	r = run()
	eq(t, "unchanged", r.Mode, "unchanged")

	// A copy an older version parsed is downloaded again, though the file is
	// the same.
	meta := filepath.Join(e.u.dir, ecoDir("Ubuntu:noble"), "meta.json")
	b, err := os.ReadFile(meta)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(b), `"rev": 1`, `"rev": 0`, 1)
	if old == string(b) {
		t.Fatalf("no rev in %s", b)
	}
	if err := os.WriteFile(meta, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(time.Hour)
	eq(t, "older parser", run().Mode, "full")
	e.now = e.now.Add(time.Hour)
	eq(t, "unchanged again", run().Mode, "unchanged")

	// Another release cannot be named into a path or a URL.
	if _, err := e.u.Run(context.Background(), e.st, []string{"Ubuntu:../noble"}, RunID(e.now)); err == nil {
		t.Error("Ubuntu:../noble accepted")
	}
	for _, p := range paths {
		if p != "/oval/com.ubuntu.noble.usn.oval.xml.bz2" {
			t.Errorf("requested %s", p)
		}
	}
	eq(t, "dir", ecoDir("Ubuntu:noble"), "Ubuntu_noble")
}

// Real uname -r outputs: Ubuntu's are matched as their line and flavour,
// the rest are not Ubuntu kernels.
func TestRunningKernel(t *testing.T) {
	for _, c := range []struct{ uname, name, version string }{
		{"6.8.0-35-generic", "linux-running-6.8.0-generic", "6.8.0-35"},
		{"6.8.0-1005-raspi", "linux-running-6.8.0-raspi", "6.8.0-1005"},
		{"6.14.0-1012-aws", "linux-running-6.14.0-aws", "6.14.0-1012"},
		{"6.8.0-49-generic-64k", "linux-running-6.8.0-generic-64k", "6.8.0-49"},
		{"7.0.0-14-generic\n", "linux-running-7.0.0-generic", "7.0.0-14"},
		{"6.12.47+rpt-rpi-2712", "", ""},                         // Raspberry Pi OS
		{"5.14.0-70.13.1.el9_0.x86_64", "", ""},                  // Rocky Linux
		{"6.6.58-0-lts", "linux-running-6.6.58-lts", "6.6.58-0"}, // Alpine: not asked for
		{"6.8.0-35-generic; reboot", "", ""},
	} {
		name, version, ok := RunningKernel(c.uname)
		if ok != (c.name != "") || name != c.name || version != c.version {
			t.Errorf("%q: %q %q %v, want %q %q", c.uname, name, version, ok, c.name, c.version)
		}
	}
}
