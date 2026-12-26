package advisories

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"
)

// putDistro serves a record of the distribution that affects the releases
// given, as OSV's Debian records do.
func (f *fakeOSV) putDistro(id, pkg string, modified time.Time, fixed string, releases ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var affected []any
	for _, rel := range releases {
		affected = append(affected, map[string]any{
			"package": map[string]string{"ecosystem": rel, "name": pkg},
			"ranges":  []any{map[string]any{"type": "ECOSYSTEM", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": fixed}}}},
		})
	}
	f.recs[id] = map[string]any{"id": id, "modified": modified.Format(time.RFC3339Nano), "affected": affected}
	f.csvTimes[id] = modified
}

func (e *env) updateEco(t *testing.T, eco string) Result {
	t.Helper()
	e.fake.reset()
	rs, err := e.u.Run(context.Background(), e.st, []string{eco}, RunID(e.now))
	if err != nil {
		t.Fatal(err)
	}
	return rs[0]
}

func (e *env) ids(t *testing.T, eco, pkg string) []string {
	t.Helper()
	recs, err := Open(e.st.Paths.Cache).Lookup(eco, pkg)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		out = append(out, r.ID)
	}
	slices.Sort(out)
	return out
}

func TestDistroRelease(t *testing.T) {
	e := newEnv(t)
	e.fake.putDistro("DEBIAN-CVE-2026-1", "openssl", t0, "3.5.1-1+deb13u1", "Debian:12", "Debian:13")
	e.fake.putDistro("DEBIAN-CVE-2026-2", "openssl", t0, "3.0.17-1~deb12u1", "Debian:12")
	e.fake.putDistro("DSA-6000-1", "curl", t0.Add(-time.Hour), "8.14.1-2+deb13u1", "Debian:13")

	// First run: the distribution's dump, and only what affects the release.
	r := e.updateEco(t, "Debian:13")
	eq(t, "mode", r.Mode, "full")
	eq(t, "records", r.Records, 2)
	eq(t, "dump", e.fake.took("/Debian/all.zip"), 1)
	eq(t, "openssl", e.ids(t, "Debian:13", "openssl"), []string{"DEBIAN-CVE-2026-1"})
	eq(t, "curl", e.ids(t, "Debian:13", "curl"), []string{"DSA-6000-1"})

	// Then the distribution's change index and single records: one new for
	// the release, one for another release only (left out), and one that
	// no longer affects the release (taken out).
	e.now = e.now.Add(time.Hour)
	t1 := t0.Add(30 * time.Minute)
	e.fake.putDistro("DEBIAN-CVE-2026-3", "openssl", t1, "3.5.1-1+deb13u2", "Debian:13")
	e.fake.putDistro("DEBIAN-CVE-2026-4", "zlib", t1, "1.2.13-1", "Debian:12")
	e.fake.putDistro("DEBIAN-CVE-2026-1", "openssl", t1, "3.0.17-1~deb12u2", "Debian:12")
	r = e.updateEco(t, "Debian:13")
	eq(t, "mode", r.Mode, "incremental")
	eq(t, "records", r.Records, 2)
	eq(t, "dumps", e.fake.took("/Debian:13/all.zip")+e.fake.took("/Debian/all.zip"), 0)
	eq(t, "index", e.fake.took("/Debian/modified_id.csv") > 0, true)
	eq(t, "fetched", e.fake.took("/Debian/DEBIAN-CVE-2026-"), 3)
	eq(t, "openssl", e.ids(t, "Debian:13", "openssl"), []string{"DEBIAN-CVE-2026-3"})
	eq(t, "zlib", e.ids(t, "Debian:13", "zlib"), []string(nil))
	if !slices.Contains(r.Changed, "DEBIAN-CVE-2026-1") || !slices.Contains(r.Changed, "DEBIAN-CVE-2026-3") {
		t.Errorf("changed: %v", r.Changed)
	}

	// Watermarks and folders keep the release apart from the distribution.
	found := false
	for _, w := range e.state(t).AdvisoryWatermarks {
		found = found || w.Name == "osv-Debian:13"
	}
	eq(t, "watermark", found, true)
}

func TestDistroMassRewriteDownloadsTheDump(t *testing.T) {
	e := newEnv(t)
	e.fake.putDistro("ALSA-1", "kernel", t0, "5.14.0-1.el9", "AlmaLinux:9")
	r := e.updateEco(t, "AlmaLinux:9")
	eq(t, "first", r.Mode, "full")
	eq(t, "dump", e.fake.took("/AlmaLinux/all.zip"), 1)
	e.now = e.now.Add(time.Hour)
	for i := 0; i <= maxDistroFetch; i++ {
		e.fake.putDistro("ALSA-9"+strconv.Itoa(i), "kernel", t0.Add(time.Minute), "5.14.0-2.el9", "AlmaLinux:9")
	}
	e.u.CSVChunk = 1 << 20
	r = e.updateEco(t, "AlmaLinux:9")
	eq(t, "rewrite", r.Mode, "full")
	eq(t, "records", r.Records, maxDistroFetch+2)
}

func TestDistroNames(t *testing.T) {
	for eco, want := range map[string]string{
		"Debian:13": "Debian", "Alpine:v3.20": "Alpine", "Rocky Linux:9": "Rocky Linux", "AlmaLinux:10": "AlmaLinux",
		"Debian": "", "Debian:../x": "", "Ubuntu:24.04:LTS": "", "Rocky Linux:9/../../x": "", "Alpine:3.20": "",
	} {
		base, _ := DistroRelease(eco)
		if base != want {
			t.Errorf("%q: %q", eco, base)
		}
		if want == "" && knownEcosystem(eco) {
			t.Errorf("%q accepted", eco)
		}
	}
	for in, want := range map[[3]string]string{
		{"debian", "13", "trixie"}: "Debian:13", {"raspbian", "13", "trixie"}: "Debian:13", {"debian", "12.11", ""}: "Debian:12",
		{"alpine", "3.20.10", ""}: "Alpine:v3.20", {"rocky", "9.9", ""}: "Rocky Linux:9", {"almalinux", "9.6", ""}: "AlmaLinux:9",
		{"ubuntu", "26.04", "resolute"}: "Ubuntu:resolute", {"ubuntu", "26.04", ""}: "", {"ubuntu", "24.04", "../x"}: "",
		{"fedora", "41", ""}: "", {"debian", "", ""}: "", {"alpine", "edge", ""}: "",
	} {
		if got := DistroEcosystem(in[0], in[1], in[2]); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
	eq(t, "dir", ecoDir("Rocky Linux:9"), "Rocky_Linux_9")
	eq(t, "url", osvSegment("Rocky Linux:9"), "Rocky%20Linux")
	eq(t, "url", osvSegment("Debian:13"), "Debian")
	eq(t, "npm", ecoDir("npm")+osvSegment("npm"), "npmnpm")
}
