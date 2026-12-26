package match

import (
	"testing"

	"github.com/heedguard/heedguard/internal/advisories"
)

func npmRecord(id string, events ...advisories.Event) *advisories.Record {
	return &advisories.Record{ID: id, Affected: []advisories.Affected{{
		Package: advisories.Package{Ecosystem: "npm", Name: "lodash"},
		Ranges:  []advisories.Range{{Type: "SEMVER", Events: events}},
	}}}
}

func TestKnownBest(t *testing.T) {
	in := func(v string) advisories.Event { return advisories.Event{Introduced: v} }
	fx := func(v string) advisories.Event { return advisories.Event{Fixed: v} }
	a := npmRecord("A", in("0"), fx("4.17.21"))
	b := npmRecord("B", in("0"), fx("4.18.0"))
	c := npmRecord("C", in("4.17.23"), fx("4.18.1")) // the fix of B has its own
	major := npmRecord("D", in("0"), fx("5.0.0"))
	never := npmRecord("E", in("0"))
	pre := npmRecord("F", in("0"), fx("4.18.2-rc.1"))
	mal := npmRecord("MAL-1", in("4.18.1"), fx("4.18.3"))
	four := func(v string) bool { return v[0] == '4' }
	for _, x := range []struct {
		name string
		all  []*advisories.Record
		of   *advisories.Record
		from string
		want string
	}{
		{"alone", []*advisories.Record{a}, a, "4.17.21", "4.17.21"},
		{"clear of the others", []*advisories.Record{a, b, c}, a, "4.17.21", "4.18.1"},
		{"the same for the next finding", []*advisories.Record{a, b, c}, b, "4.18.0", "4.18.1"},
		{"not to another major", []*advisories.Record{a, major}, a, "4.17.21", "4.17.21"},
		{"one without a fix does not hide the rest", []*advisories.Record{a, b, c, never}, a, "4.17.21", "4.18.1"},
		{"no prerelease", []*advisories.Record{a, pre}, a, "4.17.21", "4.17.21"},
		{"never malicious", []*advisories.Record{a, b, c, mal}, a, "4.17.21", "4.18.3"},
	} {
		if got := NewKnown(x.all, "npm", "lodash").Best([]*advisories.Record{x.of}, x.from, four); got != x.want {
			t.Errorf("%s: %s, want %s", x.name, got, x.want)
		}
	}
	if got := (*Known)(nil).Best(nil, "1.0.0", four); got != "1.0.0" {
		t.Error(got)
	}
}
