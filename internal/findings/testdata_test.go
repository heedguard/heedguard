package findings

import (
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/match"
)

// A finding is test data when every location is; a malicious or KEV one
// only when every location is in a marked folder.
func TestTestData(t *testing.T) {
	loc := func(ts ...TestData) []Located {
		var ls []Located
		for _, x := range ts {
			ls = append(ls, Located{TestData: x})
		}
		return ls
	}
	for _, c := range []struct {
		name   string
		locs   []Located
		strict bool
		want   bool
	}{
		{"auto", loc(AutoTestData), false, true},
		{"auto and marked", loc(AutoTestData, MarkedTestData), false, true},
		{"one real location", loc(AutoTestData, NotTestData), false, false},
		{"malicious, auto", loc(AutoTestData), true, false},
		{"malicious, marked", loc(MarkedTestData, MarkedTestData), true, true},
		{"malicious, one auto", loc(MarkedTestData, AutoTestData), true, false},
		{"no locations", nil, false, false},
	} {
		if got := testData(c.locs, c.strict); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// Test data goes after the real locations and is marked, but not for a
// malicious package outside a marked folder.
func TestTestDataLocations(t *testing.T) {
	locs := []Located{
		{Location: match.Location{Path: "/r/testdata/a"}, TestData: AutoTestData},
		{Location: match.Location{Path: "/r/b"}},
	}
	for _, malicious := range []bool{false, true} {
		m := match.Match{ID: "F-X", Ecosystem: "npm", Package: "p", Malicious: malicious, Records: []*advisories.Record{{ID: "X"}}}
		f := Assemble(m, locs, nil, time.Time{}, nil)
		a, b := f.Locations[0], f.Locations[1]
		if malicious && (a.TestData || b.TestData || a.Path != "/r/testdata/a") ||
			!malicious && (a.TestData || !b.TestData || a.Path != "/r/b") {
			t.Errorf("malicious %v: %+v", malicious, f.Locations)
		}
	}
}
