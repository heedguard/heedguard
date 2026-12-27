package findings

import (
	"slices"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/match"
)

// Malware whose report lists other versions is as urgent as any, and says
// which it lists, five at most.
func TestNamedVersionsKeepTheLevel(t *testing.T) {
	m := match.Match{ID: "F-1", Ecosystem: "npm", Package: "p", Malicious: true,
		Records:   []*advisories.Record{{ID: "MAL-2026-1"}},
		Locations: []match.Location{{Path: "/a/package-lock.json", Version: "1.0.0", Named: []string{"2.0.0", "2.0.1", "2.0.2", "2.0.3", "2.0.4", "2.0.5", "2.0.6"}}}}
	f := Assemble(m, []Located{{Machine: "local", Location: m.Locations[0]}}, nil, time.Time{}, nil)
	l := f.Locations[0]
	if f.Kind != "malicious" || f.Level != "urgent" {
		t.Errorf("%s %s", f.Kind, f.Level)
	}
	if !slices.Equal(l.NamedVersions, []string{"2.0.0", "2.0.1", "2.0.2", "2.0.3", "2.0.4"}) || l.MoreNamed != 2 {
		t.Errorf("%q and %d more", l.NamedVersions, l.MoreNamed)
	}
}
