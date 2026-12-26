package advisories

import (
	"slices"
	"testing"
	"time"
)

func TestBackfill(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	old := now.Add(-30 * 24 * time.Hour)
	rec := func(id string, published time.Time, aliases []string, eco, name, fixed string) *Record {
		return &Record{ID: id, Modified: published, Published: published, Aliases: aliases,
			Affected: []Affected{{Package: Package{Ecosystem: eco, Name: name},
				Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: fixed}}}}}}}
	}
	const rocky, alma = "Rocky Linux:9", "AlmaLinux:9"
	own := []*Record{rec("RLSA-2024:0001", old, []string{"CVE-2024-1"}, rocky, "glibc", "2.34-83.el9_3.7")}
	other := []*Record{
		// Rocky has no erratum for this fix: taken, without the suffix.
		rec("ALSA-2023:5453", old, []string{"CVE-2023-4911"}, alma, "glibc", "2.34-60.el9_2.7.alma"),
		// Same with a numbered suffix.
		rec("ALSA-2023:6000", old, []string{"CVE-2023-6000"}, alma, "glibc", "2.34-61.el9_2.alma.1"),
		// Rocky's own record has its CVE.
		rec("ALSA-2024:0002", old, []string{"CVE-2024-1"}, alma, "glibc", "2.34-83.el9_3.7.alma"),
		// Rocky's own record has its number.
		rec("ALSA-2024:0001", old, []string{"CVE-2024-9"}, alma, "glibc", "2.34-83.el9_3.7.alma"),
		// Too recent: Rocky may not have built it yet.
		rec("ALSA-2026:9000", now.Add(-2*24*time.Hour), []string{"CVE-2026-9"}, alma, "glibc", "2.34-90.el9.alma"),
		// No CVE to tell whether Rocky covers it.
		rec("ALSA-2025:0003", old, nil, alma, "glibc", "2.34-84.el9.alma"),
		// A build of AlmaLinux's own repos.
		rec("ALSA-2025:0004", old, []string{"CVE-2025-4"}, alma, "glibc", "2.34-85.el9.alma.plus"),
		// Another package.
		rec("ALSA-2025:0005", old, []string{"CVE-2025-5"}, alma, "openssl", "3.0.7-1.el9.alma"),
		// Not an advisory: a bug fix notice.
		rec("ALBA-2025:0006", old, []string{"CVE-2025-6"}, alma, "glibc", "2.34-86.el9.alma"),
	}
	got := backfill(rocky, alma, "glibc", own, other, now)
	var ids []string
	for _, r := range got {
		ids = append(ids, r.ID)
		a := r.Affected[0]
		if len(r.Affected) != 1 || a.Package != (Package{Ecosystem: rocky, Name: "glibc"}) {
			t.Errorf("%s: affected %+v", r.ID, r.Affected)
		}
	}
	if want := []string{"ALSA-2023:5453", "ALSA-2023:6000"}; !slices.Equal(ids, want) {
		t.Fatalf("taken %v, want %v", ids, want)
	}
	if f := got[0].Affected[0].Ranges[0].Events[1].Fixed; f != "2.34-60.el9_2.7" {
		t.Errorf("fixed %q: AlmaLinux's suffix left", f)
	}
	if f := got[1].Affected[0].Ranges[0].Events[1].Fixed; f != "2.34-61.el9_2" {
		t.Errorf("fixed %q: AlmaLinux's suffix left", f)
	}
	if other[0].Affected[0].Package.Ecosystem != alma || other[0].Affected[0].Ranges[0].Events[1].Fixed != "2.34-60.el9_2.7.alma" {
		t.Error("AlmaLinux's own record was changed")
	}
	if !IsBackfill(rocky, got[0]) || IsBackfill(rocky, own[0]) || IsBackfill(alma, other[0]) {
		t.Error("IsBackfill")
	}
}

func TestBackfillReleases(t *testing.T) {
	if got := CompanionsOf("Rocky Linux:9"); !slices.Equal(got, []string{"AlmaLinux:9", "Red Hat CVE:9"}) {
		t.Errorf("CompanionsOf(Rocky Linux:9) = %v", got)
	}
	if got := CompanionsOf("AlmaLinux:9"); !slices.Equal(got, []string{"Red Hat CVE:9"}) {
		t.Errorf("CompanionsOf(AlmaLinux:9) = %v", got)
	}
	if got := BackfillFor("AlmaLinux:8"); !slices.Equal(got, []string{"Rocky Linux:8"}) {
		t.Errorf("BackfillFor(AlmaLinux:8) = %v", got)
	}
	// Red Hat publishes no OVAL for its version 10.
	if got := CompanionsOf("Rocky Linux:10"); !slices.Equal(got, []string{"AlmaLinux:10"}) {
		t.Errorf("CompanionsOf(Rocky Linux:10) = %v", got)
	}
	if got := CompanionsOf("Debian:12"); len(got) != 0 {
		t.Errorf("CompanionsOf(Debian:12) = %v", got)
	}
	if got := BackfillFor("Red Hat CVE:9"); !slices.Equal(got, []string{"AlmaLinux:9", "Rocky Linux:9"}) {
		t.Errorf("BackfillFor(Red Hat CVE:9) = %v", got)
	}
	if got := BackfillFor("Debian:12"); got != nil {
		t.Errorf("BackfillFor(Debian:12) = %v", got)
	}
}
