package match

import (
	"slices"
	"testing"

	"github.com/heedguard/heedguard/internal/advisories"
)

// The shapes of the advisories GitHub marks as malware, with the real
// ones they were measured on.
func TestMalicious(t *testing.T) {
	type ev = advisories.Event
	entry := func(eco, name string, versions []string, evs ...ev) advisories.Affected {
		a := advisories.Affected{Package: advisories.Package{Ecosystem: eco, Name: name}, Versions: versions}
		if len(evs) > 0 {
			a.Ranges = []advisories.Range{{Type: "SEMVER", Events: evs}}
		}
		return a
	}
	npm := func(versions []string, evs ...ev) []advisories.Affected {
		return []advisories.Affected{entry("npm", "p", versions, evs...)}
	}
	from, to, last := func(v string) ev { return ev{Introduced: v} }, func(v string) ev { return ev{Fixed: v} }, func(v string) ev { return ev{LastAffected: v} }
	for _, c := range []struct {
		name      string
		id        string
		unmarked  bool
		unchecked bool
		affected  []advisories.Affected
		version   string
		want      bool
	}{
		{name: "ua-parser-js: one hijacked release", affected: npm([]string{"0.7.29"}, from("0.7.29"), to("0.7.30")), version: "0.7.29", want: true},
		{name: "the clean release", affected: npm([]string{"0.7.29"}, from("0.7.29"), to("0.7.30")), version: "0.7.30"},
		{name: "event-stream: one release, fixed in another major", affected: npm([]string{"3.3.6"}, from("3.3.6"), to("4.0.0")), version: "3.3.6", want: true},
		{name: "xrpl: a range within a minor", affected: npm(nil, from("4.2.1"), to("4.2.5")), version: "4.2.3", want: true},
		{name: "crossenv: all of it, up to the last", affected: npm(nil, from("0"), last("1.0.1")), version: "1.0.0", want: true},
		{name: "a typosquat, every version", affected: npm(nil, from("0")), version: "9.9.9", want: true},
		{name: "a list of versions", affected: npm([]string{"3.5.3", "3.6.2"}), version: "3.6.2", want: true},
		{name: "@usebruno/cli: exposed to axios", affected: npm(nil, from("0"), to("3.2.1")), version: "3.0.0"},
		{name: "@metamask/sdk: exposed to debug", affected: npm(nil, from("0.16.0"), to("0.33.1")), version: "0.33.0"},
		{name: "a range that reopens in another line", affected: npm(nil, from("1.0.1"), to("1.0.2"), from("2.0.1"), to("2.0.2")), version: "2.0.1"},
		{name: "the wide entry of two", affected: append(npm([]string{"5.0.0"}, from("5.0.0"), to("5.0.1")), npm(nil, from("0"), to("3.2.1"))...), version: "3.0.0"},
		{name: "another package of the record", affected: []advisories.Affected{entry("npm", "q", []string{"1.0.0"}), entry("npm", "p", nil, from("0"), to("2.0.0"))}, version: "1.0.0"},
		{name: "another ecosystem", affected: []advisories.Affected{entry("PyPI", "p", []string{"1.0.0"})}, version: "1.0.0"},
		{name: "no mark", unmarked: true, affected: npm([]string{"0.7.29"}, from("0.7.29"), to("0.7.30")), version: "0.7.29"},
		{name: "not reviewed by GitHub", unchecked: true, affected: npm([]string{"0.7.29"}), version: "0.7.29"},
		{name: "a MAL- record", id: "MAL-2026-1", unmarked: true, affected: npm(nil, from("0"), to("3.2.1")), version: "3.0.0", want: true},
		{name: "a version that cannot be compared", affected: npm(nil, from("0")), version: "nope"},
	} {
		r := &advisories.Record{ID: "GHSA-x", Affected: c.affected}
		if c.id != "" {
			r.ID = c.id
		}
		if !c.unmarked {
			r.DatabaseSpecific.CWEs = []string{advisories.EmbeddedMalware}
			if !c.unchecked {
				r.DatabaseSpecific.Reviewed = true
			}
		}
		if got := Malicious(r, "npm", "p", c.version); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// What a malware report lists is said when the installed version is only
// in it through a range of every version.
func TestNamed(t *testing.T) {
	type ev = advisories.Event
	all := []ev{{Introduced: "0"}}
	rec := func(versions []string, evs ...[]ev) *advisories.Record {
		a := advisories.Affected{Package: advisories.Package{Ecosystem: "npm", Name: "p"}, Versions: versions}
		for _, e := range evs {
			a.Ranges = append(a.Ranges, advisories.Range{Type: "SEMVER", Events: e})
		}
		return &advisories.Record{ID: "MAL-2026-1", Affected: []advisories.Affected{a}}
	}
	for _, c := range []struct {
		name    string
		reports []*advisories.Record
		want    []string
	}{
		{"every version, and one listed", []*advisories.Record{rec([]string{"4.0.1"}, all)}, []string{"4.0.1"}},
		{"sorted as versions, once each", []*advisories.Record{rec([]string{"4.0.10", "4.0.9"}, all), rec([]string{"4.0.9"}, all)}, []string{"4.0.9", "4.0.10"}},
		{"it is listed", []*advisories.Record{rec([]string{"4.0.0", "4.0.1"}, all)}, nil},
		{"listed with another spelling", []*advisories.Record{rec([]string{"v4.0.0", "4.0.1"}, all)}, nil},
		{"none listed", []*advisories.Record{rec(nil, all)}, nil},
		{"another report lists none", []*advisories.Record{rec([]string{"4.0.1"}, all), rec(nil, all)}, nil},
		{"another report lists it", []*advisories.Record{rec([]string{"4.0.1"}, all), rec([]string{"4.0.0"})}, nil},
		{"a narrower range reaches it", []*advisories.Record{rec([]string{"4.0.1"}, all, []ev{{Introduced: "3.0.0"}, {Fixed: "4.0.2"}})}, nil},
		{"what is listed is no version", []*advisories.Record{rec([]string{"$(id)"}, all)}, nil},
		{"no report", nil, nil},
	} {
		if got := named(c.reports, "npm", "p", "4.0.0"); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
