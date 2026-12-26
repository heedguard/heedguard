package advisories_test

import (
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/match"
)

type recs []*advisories.Record

func (r recs) Lookup(eco, name string) ([]*advisories.Record, error) { return r, nil }
func (r recs) Get(eco, id string) (*advisories.Record, error)        { return nil, nil }

// An AlmaLinux fix taken for Rocky Linux matches Rocky's build of it: the
// ".alma" suffix, left in, would sort after it and keep a fixed server
// vulnerable.
func TestBackfillMatchesRockyBuilds(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	alma := &advisories.Record{ID: "ALSA-2023:5453", Modified: now.AddDate(-3, 0, 0), Published: now.AddDate(-3, 0, 0),
		Aliases: []string{"CVE-2023-4911"},
		Affected: []advisories.Affected{{Package: advisories.Package{Ecosystem: "AlmaLinux:9", Name: "glibc"},
			Ranges: []advisories.Range{{Type: "ECOSYSTEM", Events: []advisories.Event{{Introduced: "0"}, {Fixed: "2.34-60.el9_2.7.alma"}}}}}}}
	got := advisories.Backfill("Rocky Linux:9", "AlmaLinux:9", "glibc", nil, []*advisories.Record{alma}, now)
	if len(got) != 1 {
		t.Fatalf("not taken: %v", got)
	}
	for _, c := range []struct {
		version string
		finding bool
	}{
		{"2.34-60.el9_2.6", true},
		{"2.34-60.el9_2.7", false}, // Rocky's build of the fix
		{"2.34-83.el9_3.7", false},
	} {
		res := match.Run(recs(got), match.Input{Now: now, Packages: []match.Package{
			{Ecosystem: "Rocky Linux:9", Name: "glibc", Version: c.version, Location: "rpm", Machine: "rocky"}}})
		if len(res.Errors) > 0 {
			t.Fatal(res.Errors)
		}
		if (len(res.Matches) > 0) != c.finding {
			t.Errorf("glibc %s: %d findings, want any = %v", c.version, len(res.Matches), c.finding)
		}
	}
}
