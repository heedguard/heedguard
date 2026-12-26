package advisories

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPendingEcosystems(t *testing.T) {
	for release, want := range map[string]string{
		"Ubuntu:noble": "Ubuntu CVE:noble", "Rocky Linux:9": "Red Hat CVE:9", "AlmaLinux:8": "Red Hat CVE:8", "Alpine:v3.22": "Alpine CVE:v3.22",
		"Rocky Linux:10": "", "Debian:13": "", "npm": "", "Ubuntu:../x": "", "Alpine:v3.22/..": "",
	} {
		eco, ok := PendingEcosystem(release)
		if ok != (want != "") || (ok && eco != want) {
			t.Errorf("%s: %q %v, want %q", release, eco, ok, want)
		}
		if !ok {
			continue
		}
		if !slices.Contains(pendingReleases(eco), release) || !IsKnown(eco) || strings.ContainsAny(ecoDir(eco), ": ") {
			t.Errorf("%s: %v, folder %q", eco, pendingReleases(eco), ecoDir(eco))
		}
		if back, ok := PendingOfSource(pendingSource(eco)); !ok || back != eco {
			t.Errorf("%s from its source: %q", eco, back)
		}
	}
	for eco, want := range map[string]string{"Ubuntu:noble": "Ubuntu", "Rocky Linux:10": "Red Hat", "Debian:13": "Debian", "npm": ""} {
		eq(t, eco, PendingBy(eco), want)
	}
}

func redHatDef(id, severity, cvss, components string) string {
	res := ""
	if components != "" {
		res = "<component>" + strings.Join(strings.Fields(components), "</component><component>") + "</component>"
		res = `<affected><resolution state="Affected">` + res + `</resolution></affected>`
	}
	return `<definition class="vulnerability" id="oval:com.redhat.cve:def:1" version="1"><metadata><title>x</title>
<reference ref_id="` + id + `" source="CVE"/><description>a &lt;definition &gt; in the text</description>
<advisory from="secalert@redhat.com"><severity>` + severity + `</severity><cve cvss3="` + cvss + `" public="20261201">` + id + `</cve>` + res + `
<affected_cpe_list><cpe>cpe:/o:redhat:enterprise_linux:9</cpe></affected_cpe_list></advisory></metadata>
<criteria operator="OR"><criterion comment="x" test_ref="t"/></criteria></definition>
`
}

func redHatOVAL() string {
	const cvss = "7.8/CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
	return "<oval_definitions><definitions>\n" +
		`<definition class="patch" id="p" version="1"><metadata><title>RHSA</title></metadata></definition>` +
		redHatDef("CVE-2026-1001", "Important", cvss, "kernel kernel-core kernel-modules kernel-modules-core kernel-rt-core perf") +
		redHatDef("CVE-2026-1002", "Low", "", "sqlite sqlite-libs nodejs:22/npm") +
		redHatDef("CVE-2026-1003", "Moderate", cvss, "") + // fixed
		redHatDef("CVE-2026-1004", "Moderate", cvss, "nodejs:22/npm") + // only a module
		redHatDef("CVE-2026-1005", "Moderate", cvss, "$(id)") +
		redHatDef("not-a-cve", "Moderate", cvss, "expat") +
		redHatDef("CVE-2026-1006", "Critical", cvss, "glibc") +
		"</definitions><tests/></oval_definitions>"
}

// Only what Red Hat has not fixed is kept, with one package per flavour of
// the kernel and none of a module's.
func TestParseRedHatOVAL(t *testing.T) {
	const eco = "Red Hat CVE:9"
	recs, total, skipped, err := parseRedHatOVAL(eco, strings.NewReader(redHatOVAL()))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "total", total, 7)
	eq(t, "skipped", skipped, 2)
	got := map[string][]string{}
	for id, r := range recs {
		for _, a := range r.Affected {
			eq(t, "ecosystem", a.Package.Ecosystem, eco)
			got[id] = append(got[id], a.Package.Name)
		}
	}
	eq(t, "pending", got, map[string][]string{"CVE-2026-1001": {"kernel-core", "kernel-rt-core"}, "CVE-2026-1002": {"sqlite", "sqlite-libs"}, "CVE-2026-1006": {"glibc"}})
	r := recs["CVE-2026-1001"]
	eq(t, "severity", r.DatabaseSpecific.Severity, "HIGH")
	eq(t, "cvss", r.Severity, []Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}})
	eq(t, "published", r.Published.Format(time.DateOnly), "2026-12-01")

	whole := redHatOVAL()
	for name, body := range map[string]string{
		"cut short": whole[:len(whole)/2], "another version": strings.ReplaceAll(whole, "enterprise_linux:9", "enterprise_linux:8"),
		"no CVEs": "<definitions></definitions>", "a page": "Page not found.",
	} {
		if _, _, _, err := parseRedHatOVAL(eco, strings.NewReader(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Definitions are found whatever the size of the reads and theirs.
func TestEachDefinition(t *testing.T) {
	big := redHatDef("CVE-2026-1009", "Low", "", strings.Repeat("glibc ", 400_000)) // over the buffer
	var ids int
	err := eachDefinition(io.MultiReader(strings.NewReader("<definitions>"), oneByte{strings.NewReader(redHatDef("CVE-2026-1001", "Low", "", "expat"))},
		strings.NewReader(big+"</definitions>")), func([]byte) { ids++ })
	if err != nil || ids != 2 {
		t.Errorf("%d definitions, %v", ids, err)
	}
	huge := "<definition " + strings.Repeat("x", 3*maxRedHatDef)
	if err := eachDefinition(strings.NewReader(huge), func([]byte) {}); !errors.Is(err, ErrRejected) {
		t.Errorf("a definition with no end: %v", err)
	}
}

type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) { return o.r.Read(p[:1]) }

func alpineItemJSON(id, vector, states string) string {
	return fmt.Sprintf(`{"id":"https://security.alpinelinux.org/vuln/%s","cvss3":{"score":0.0,"vector":%s},"description":"x","state":[%s]}`, id, vector, states)
}

func alpineState(repo, pkg, version string, fixed bool) string {
	return fmt.Sprintf(`{"fixed":%v,"repo":%q,"packageVersion":"https://security.alpinelinux.org/srcpkg/%s/%s"}`, fixed, repo, pkg, version)
}

// The tracker is downloaded once a day, and what it lists as affected is
// the release's unless secdb has its fix.
func TestAlpineTracker(t *testing.T) {
	const eco = "Alpine CVE:v3.22"
	const vector = `"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"`
	main := `{"@context":{"a":[1]},"items":[` + strings.Join([]string{
		alpineItemJSON("CVE-2026-1001", vector, alpineState("3.22-main", "busybox", "1.37.0-r12", false)+","+alpineState("edge-main", "busybox", "1.38.0-r0", false)),
		alpineItemJSON("CVE-2026-1002", "null", alpineState("3.22-main", "zlib", "1.3-r0", false)+","+alpineState("3.22-main", "zlib", "1.3-r1", true)),
		alpineItemJSON("CVE-2026-1003", "null", alpineState("edge-main", "zlib", "1.3-r0", false)),
		alpineItemJSON("CVE-2026-1004", "null", alpineState("3.22-main", "$(id)", "1", false)),
	}, ",") + `],"type":"x"}`
	community := `{"items":[` + alpineItemJSON("CVE-2026-1005", "null", alpineState("3.22-community", "nginx", "1.28-r0", false)) + `]}`

	e := newEnv(t)
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("%s: Accept %q", r.URL.Path, r.Header.Get("Accept"))
		}
		asked++
		switch r.URL.Path {
		case "/branch/3.22-main":
			io.WriteString(w, main)
		case "/branch/3.22-community":
			io.WriteString(w, community)
		default:
			io.WriteString(w, `{"items":[]}`) // a branch it does not follow
		}
	}))
	defer srv.Close()
	e.u.AlpineTrackerBase = srv.URL
	run := func(eco string) Result {
		t.Helper()
		rs, err := e.u.Run(context.Background(), e.st, []string{eco}, RunID(e.now))
		if err != nil {
			t.Fatal(err)
		}
		return rs[0]
	}
	r := run(eco)
	eq(t, "name", r.Name, "cve-Alpine:v3.22")
	eq(t, "listed", r.Records, 5)
	eq(t, "skipped", r.RecordsSkipped, 1)
	db := Open(e.st.Paths.Cache)
	recs, err := db.Lookup(eco, "busybox")
	if err != nil || len(recs) != 1 {
		t.Fatal(recs, err)
	}
	eq(t, "versions", recs[0].Affected[0].Versions, []string{"1.37.0-r12"})
	eq(t, "cvss", len(recs[0].Severity), 1)
	eq(t, "zlib", e.ids(t, eco, "zlib"), []string{"CVE-2026-1002"})
	eq(t, "community", e.ids(t, eco, "nginx"), []string{"CVE-2026-1005"})
	eq(t, "covers the release", db.OnlyFixed("Alpine:v3.22"), false)

	asked = 0
	e.now = e.now.Add(23 * time.Hour)
	eq(t, "the same day", run(eco).Mode, "unchanged")
	eq(t, "requests", asked, 0)
	e.now = e.now.Add(2 * time.Hour)
	r = run(eco)
	eq(t, "the next day", r.Mode, "full")
	eq(t, "changed", r.RecordsChanged, 0)
	eq(t, "requests", asked, 2)

	// An old release has no data: not an error, but it answers for less.
	eq(t, "old release", run("Alpine CVE:v3.10").Records, 0)
	eq(t, "only fixed", Open(e.st.Paths.Cache).OnlyFixed("Alpine:v3.10"), true)

	for name, body := range map[string]string{
		"one repository": main, "an error": `{"error":"x"}{"error":"x"}`, "cut short": main + community[:40], "a page": "<html>",
	} {
		if _, _, _, err := parseAlpineTracker(eco, strings.NewReader(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// What secdb or an erratum of the release, or of AlmaLinux for Rocky
// Linux, already names is not pending.
func TestPendingFor(t *testing.T) {
	r := func(id, eco string, aliases ...string) *Record {
		return &Record{ID: id, Aliases: aliases, Affected: []Affected{{Package: Package{Ecosystem: eco, Name: "expat"}, Ranges: everyVersion}}}
	}
	ids := func(rs []*Record) (out []string) {
		for _, r := range rs {
			out = append(out, r.ID)
		}
		return out
	}
	eq(t, "Alpine", ids(pendingFor("Alpine:v3.22", "Alpine CVE:v3.22", "expat", []*Record{r("ALPINE-CVE-2026-1001", "Alpine:v3.22")},
		[]*Record{r("CVE-2026-1001", "Alpine CVE:v3.22"), r("CVE-2026-1002", "Alpine CVE:v3.22")})), []string{"CVE-2026-1002"})
	eq(t, "Rocky", ids(pendingFor("Rocky Linux:9", "Red Hat CVE:9", "expat", []*Record{r("ALSA-2026:1", "Rocky Linux:9", "CVE-2026-1001")},
		[]*Record{r("CVE-2026-1001", "Red Hat CVE:9"), r("CVE-2026-1002", "Red Hat CVE:9")})), []string{"CVE-2026-1002"})
}

// Debian's "unimportant" is kept; anything else there is not, and never
// makes a record invalid.
func TestDebianUrgency(t *testing.T) {
	for in, want := range map[string]string{
		`{"urgency":"unimportant"}`: Unimportant, `{"urgency":"low"}`: "", `{"urgency":{"a":1}}`: "", `[1]`: "", `"x"`: "", `null`: "",
	} {
		var a Affected
		if err := json.Unmarshal([]byte(`{"package":{"ecosystem":"Debian:13","name":"glibc"},"ecosystem_specific":`+in+`}`), &a); err != nil {
			t.Errorf("%s: %v", in, err)
		}
		eq(t, in, a.Specific.Urgency, want)
	}
}
