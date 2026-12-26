package match

import (
	"slices"
	"testing"

	"github.com/heedguard/heedguard/internal/advisories"
)

// A distribution's advisories without a fix are findings when they are
// severe, and one keeps its identity when its notice comes out.
func TestSevereWithoutFix(t *testing.T) {
	const eco = "Ubuntu:noble"
	pending := func(id, eco, priority, vector string) *advisories.Record {
		r := rec(id, eco, "snapd", nil, rng(intro("0")))
		r.DatabaseSpecific.Severity = priority
		if vector != "" {
			r.Severity = []advisories.Severity{{Type: "CVSS_V3", Score: vector}}
		}
		return r
	}
	const critical, high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
	src := fakeSource{
		eco: {pending("CVE-2026-1", eco, "HIGH", ""), pending("CVE-2026-2", eco, "CRITICAL", ""), pending("CVE-2026-3", eco, "MODERATE", critical),
			pending("CVE-2026-4", eco, "MODERATE", high), pending("CVE-2026-5", eco, "LOW", ""), pending("CVE-2026-6", eco, "", "")},
		"Debian:13": {pending("CVE-2026-7", "Debian:13", "", critical), pending("CVE-2026-8", "Debian:13", "", high),
			pending("CVE-2026-9", "Debian:13", "", critical), pending("CVE-2026-10", "Debian:13", "", critical)},
		"AlmaLinux:9":  {pending("CVE-2026-11", "AlmaLinux:9", "HIGH", ""), pending("CVE-2026-12", "AlmaLinux:9", "MODERATE", high)},
		"Alpine:v3.22": {pending("CVE-2026-13", "Alpine:v3.22", "", critical), pending("CVE-2026-14", "Alpine:v3.22", "", "")},
	}
	// Debian does not take these for a problem; one is exploited.
	src["Debian:13"][2].Affected[0].Specific.Urgency = advisories.Unimportant
	src["Debian:13"][3].Affected[0].Specific.Urgency = advisories.Unimportant
	in := Input{Packages: []Package{pkg(eco, "snapd", "2.70", "/dpkg"), pkg("Debian:13", "snapd", "2.70", "/dpkg"),
		pkg("AlmaLinux:9", "snapd", "2.70", "rpm"), pkg("Alpine:v3.22", "snapd", "2.70", "/apk")},
		KEV: map[string]advisories.KEVEntry{"CVE-2026-5": {CVE: "CVE-2026-5"}, "CVE-2026-10": {CVE: "CVE-2026-10"}}, Now: t0}
	res := Run(src, in)
	ids := map[string]string{}
	var got []string
	for _, m := range res.Matches {
		got = append(got, m.Records[0].ID)
		ids[m.Records[0].ID] = m.ID
	}
	slices.Sort(got)
	if want := []string{"CVE-2026-1", "CVE-2026-10", "CVE-2026-11", "CVE-2026-13", "CVE-2026-2", "CVE-2026-3", "CVE-2026-5", "CVE-2026-7"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	src[eco] = []*advisories.Record{rec("USN-1-1", eco, "snapd", []string{"CVE-2026-1"}, rng(intro("0"), fixed("2.71")))}
	in.Stored, in.Packages = res.Identities, in.Packages[:1]
	res = Run(src, in)
	if len(res.Matches) != 1 || res.Matches[0].ID != ids["CVE-2026-1"] {
		t.Errorf("the notice is not the CVE's finding: %v, want %s", res.Matches, ids["CVE-2026-1"])
	}
}
