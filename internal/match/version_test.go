package match

import (
	"testing"

	"github.com/heedguard/heedguard/internal/advisories"
)

func rng(evs ...advisories.Event) advisories.Range {
	return advisories.Range{Type: "ECOSYSTEM", Events: evs}
}

func intro(v string) advisories.Event { return advisories.Event{Introduced: v} }
func fixed(v string) advisories.Event { return advisories.Event{Fixed: v} }
func last(v string) advisories.Event  { return advisories.Event{LastAffected: v} }
func limit(v string) advisories.Event { return advisories.Event{Limit: v} }

func TestInRange(t *testing.T) {
	cases := []struct {
		eco, v string
		r      advisories.Range
		want   bool
	}{
		// npm: prereleases sort before the release.
		{"npm", "1.0.0-beta.1", rng(intro("0"), fixed("1.0.0")), true},
		{"npm", "1.0.0", rng(intro("0"), fixed("1.0.0")), false},
		{"npm", "1.0.0-rc.1", rng(intro("1.0.0-beta.2"), fixed("1.0.0")), true},
		{"npm", "1.0.0-beta.1", rng(intro("1.0.0-beta.2"), fixed("1.0.0")), false},
		{"npm", "2.5.0", rng(intro("1.0.0"), fixed("1.5.0"), intro("2.0.0"), fixed("2.6.0")), true},
		{"npm", "1.7.0", rng(intro("1.0.0"), fixed("1.5.0"), intro("2.0.0"), fixed("2.6.0")), false},
		// Events out of order are sorted first.
		{"npm", "1.7.0", rng(fixed("2.6.0"), intro("2.0.0"), fixed("1.5.0"), intro("1.0.0")), false},
		{"npm", "2.1.0", rng(fixed("2.6.0"), intro("2.0.0"), fixed("1.5.0"), intro("1.0.0")), true},
		{"npm", "1.2.0", rng(intro("1.0.0"), last("1.2.0")), true},
		{"npm", "1.2.1", rng(intro("1.0.0"), last("1.2.0")), false},
		{"npm", "3.0.0", rng(intro("0"), limit("2.0.0")), false},
		{"npm", "1.0.0", rng(intro("0"), limit("2.0.0")), true},
		// An empty range affects nothing.
		{"npm", "1.0.0", rng(intro("1.0.0"), fixed("1.0.0")), false},
		{"npm", "1.0.0", advisories.Range{Type: "GIT", Events: []advisories.Event{intro("0")}}, false},
		// PyPI: epochs, prereleases, post-releases and normalization.
		{"PyPI", "1!0.5", rng(intro("0"), fixed("2.0")), false},
		{"PyPI", "0.5", rng(intro("0"), fixed("1!0.1")), true},
		{"PyPI", "1.0rc1", rng(intro("0"), fixed("1.0")), true},
		{"PyPI", "1.0.post1", rng(intro("0"), fixed("1.0")), false},
		{"PyPI", "1.0.0", rng(intro("0"), fixed("1.0")), false},
		{"PyPI", "2.0.dev3", rng(intro("2.0"), fixed("2.1")), false},
		{"PyPI", "1.0a2", rng(intro("1.0a1"), fixed("1.0b1")), true},
		// Go: pseudo-versions are prereleases of the next version.
		{"Go", "0.0.0-20230101000000-abcdef123456", rng(intro("0"), fixed("0.1.0")), true},
		{"Go", "0.0.0-20230101000000-abcdef123456", rng(intro("0"), fixed("0.0.0-20220101000000-000000000000")), false},
		{"Go", "1.2.4-0.20230101000000-abcdef123456", rng(intro("0"), fixed("1.2.4")), true},
		{"Go", "1.21.5", rng(intro("1.21.0-0"), fixed("1.21.6")), true},
		{"Go", "2.0.0+incompatible", rng(intro("0"), fixed("2.0.1")), true},
		// Homebrew: the _N revision, letter suffixes and prereleases.
		{"Homebrew", "3.2.0", rng(intro("0"), fixed("3.2.0_1")), true},
		{"Homebrew", "3.2.0_1", rng(intro("0"), fixed("3.2.0_1")), false},
		{"Homebrew", "3.2.0_2", rng(intro("0"), fixed("3.2.0")), false},
		{"Homebrew", "1.1.1w", rng(intro("0"), fixed("1.1.1x")), true},
		{"Homebrew", "1.1.1w", rng(intro("0"), fixed("1.1.1")), false},
		{"Homebrew", "1.0rc1", rng(intro("0"), fixed("1.0")), true},
		{"Homebrew", "1.0-beta2", rng(intro("0"), fixed("1.0-rc1")), true},
		{"Homebrew", "1.2.10", rng(intro("0"), fixed("1.2.9")), false},
		{"Homebrew", "2024a", rng(intro("0"), fixed("2024b")), true},
	}
	for _, c := range cases {
		v, err := parseVersion(c.eco, c.v)
		if err != nil {
			t.Errorf("%s %s: %v", c.eco, c.v, err)
			continue
		}
		got, err := inRange(c.eco, v, c.r)
		if err != nil || got != c.want {
			t.Errorf("%s %s in %+v: %v %v, want %v", c.eco, c.v, c.r.Events, got, err, c.want)
		}
	}
}

func TestAffects(t *testing.T) {
	r := &advisories.Record{ID: "GHSA-1", Affected: []advisories.Affected{
		{Package: advisories.Package{Ecosystem: "PyPI", Name: "Django"},
			// A GIT range first must not hide the ECOSYSTEM one (osv-scalibr's
			// matcher stops at it).
			Ranges:   []advisories.Range{{Type: "GIT", Repo: "https://x", Events: []advisories.Event{intro("0")}}, rng(intro("4.0"), fixed("4.2.2"))},
			Versions: []string{"3.2.0"}},
		{Package: advisories.Package{Ecosystem: "npm", Name: "django"}, Ranges: []advisories.Range{rng(intro("0"))}},
	}}
	for v, want := range map[string]bool{"4.2.1": true, "4.2.2": false, "3.2": true, "3.1": false} {
		pv, _ := parseVersion("PyPI", v)
		got, err := affects(r, "PyPI", "django", v, pv)
		if err != nil || got != want {
			t.Errorf("%s: %v %v", v, got, err)
		}
	}
	if d := describe(r, "PyPI", "django"); d != ">=4.0 <4.2.2, =3.2.0" {
		t.Errorf("describe: %q", d)
	}
	// A range whose versions cannot be parsed is an error, not a match.
	bad := &advisories.Record{ID: "PYSEC-1", Affected: []advisories.Affected{{Package: advisories.Package{Ecosystem: "PyPI", Name: "x"},
		Ranges: []advisories.Range{rng(intro("0"), fixed("not a version!"))}}}}
	pv, _ := parseVersion("PyPI", "1.0")
	if got, err := affects(bad, "PyPI", "x", "1.0", pv); got || err == nil {
		t.Errorf("bad range: %v %v", got, err)
	}
	if _, err := parseVersion("PyPI", "junk version"); err == nil {
		t.Error("junk PyPI version parsed")
	}
	if _, err := parseVersion("runtime", "1.0"); err == nil {
		t.Error("runtime parsed")
	}
}
