package match

import (
	"fmt"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
)

// Judge keeps what Run leaves out without a finding: a distribution's
// advisory without a fix and a range that cannot be compared.
func TestJudge(t *testing.T) {
	rng := func(fixed string) advisories.Range {
		evs := []advisories.Event{{Introduced: "0"}}
		if fixed != "" {
			evs = append(evs, advisories.Event{Fixed: fixed})
		}
		return advisories.Range{Type: "ECOSYSTEM", Events: evs}
	}
	cve := []string{"CVE-2026-1"}
	old := rec("GHSA-old", "npm", "gone", cve, rng("2.0.0"))
	now := time.Now()
	old.Withdrawn = &now
	src := fakeSource{
		"npm": {rec("GHSA-1", "npm", "a", cve, rng("2.0.0")), rec("GHSA-2", "npm", "b", nil, rng("2.0.0")),
			rec("GHSA-3", "npm", "c", cve, rng("not a version")), old},
		"Debian:13": {rec("DEBIAN-CVE-2026-1", "Debian:13", "curl", cve, rng("")), rec("DSA-1", "Debian:13", "openssl", cve, rng("3.5.1-2"))},
	}
	pkgs := []Package{pkg("npm", "a", "1.0.0", "/1"), pkg("npm", "a", "2.0.0", "/2"), pkg("npm", "b", "1.0.0", "/3"),
		pkg("npm", "c", "1.0.0", "/4"), pkg("npm", "gone", "1.0.0", "/5"), pkg("PyPI", "a", "1.0.0", "/6"), pkg("Linux:fedora", "a", "1", "/7"),
		pkg("Debian:13", "curl", "8.14.1-2", "/8"), pkg("Debian:13", "openssl", "3.5.1-1", "/9"), pkg("Debian:13", "openssl", "3.5.1-2", "/10")}
	got, err := Judge(src, "cve-2026-1", pkgs)
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, j := range got {
		s = append(s, j.Package.Location+" "+j.Verdict)
	}
	want := "[/1 affected /2 not_affected /4 not_comparable /8 no_fix /9 affected /10 not_affected]"
	if fmt.Sprint(s) != want {
		t.Errorf("got %v, want %s", s, want)
	}
}
