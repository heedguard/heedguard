package advisories

// Rocky Linux left part of its errata unpublished, mostly from April 2023
// to March 2024: the fixed packages shipped, but no RLSA names them, in
// Rocky's own errata (Apollo, updateinfo) or in OSV. AlmaLinux
// rebuilds the same RHEL sources with the same NVRs and did publish them,
// so a release of Rocky also reads the same release of AlmaLinux and takes
// from it what its own records leave out.

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// BackfillDelay is how old an AlmaLinux advisory must be before it counts
// for Rocky Linux. Rocky publishes most errata within two days of AlmaLinux
// (median of 1,758 pairs): a newer one may name a build Rocky has not
// shipped yet, whose command would install nothing.
const BackfillDelay = 14 * 24 * time.Hour

// BackfillSource is the AdvisoryRef source of a record taken from
// AlmaLinux for a Rocky Linux package.
const BackfillSource = "almalinux"

// almaSuffixRe is AlmaLinux's mark on its own builds: "…el9_0.7.alma" or
// "…el9_2.7.alma.1". Rocky's build of the same fix has none, and sorts
// before it; left in, the fix would never count as installed.
var almaSuffixRe = regexp.MustCompile(`\.alma(\.[0-9]{1,4})?$`)

// backfillFrom are the copies that fill the gaps of eco, in order: another
// release's advisories, then its CVEs without a fix.
func backfillFrom(eco string) []string {
	var out []string
	if rel, ok := strings.CutPrefix(eco, "Rocky Linux:"); ok {
		from := "AlmaLinux:" + rel
		if _, known := DistroRelease(from); known {
			out = append(out, from)
		}
	}
	if from, ok := PendingEcosystem(eco); ok {
		out = append(out, from)
	}
	return out
}

// BackfillFor are the releases whose gaps eco fills: an update of eco's
// advisories may change their findings too.
func BackfillFor(eco string) []string {
	if to := pendingReleases(eco); to != nil {
		return to
	}
	rel, ok := strings.CutPrefix(eco, "AlmaLinux:")
	if !ok {
		return nil
	}
	to := "Rocky Linux:" + rel
	if _, known := DistroRelease(to); !known {
		return nil
	}
	return []string{to}
}

// CompanionsOf are the ecosystems downloaded and checked together with
// eco: those in Companions, and those that fill its gaps.
func CompanionsOf(eco string) []string {
	return append(slices.Clone(Companions[eco]), backfillFrom(eco)...)
}

// IsBackfill reports whether r, found for a package of eco, was taken from
// another distribution.
func IsBackfill(eco string, r *Record) bool {
	return strings.HasPrefix(eco, "Rocky Linux:") && strings.HasPrefix(r.ID, "ALSA-")
}

// backfill returns the records of other (from release from) that apply to
// package name of eco, given eco's own records for it. An AlmaLinux
// advisory is taken when it is old enough, names a CVE, and none of its
// CVEs and no record with its number is among eco's own for the package:
// then Rocky has not published that fix for it. Its entries are renamed to
// eco and lose AlmaLinux's build suffix; one whose versions keep another
// AlmaLinux mark (a build of AlmaLinux's own repos) is left out.
//
// From a copy of CVEs without a fix, see pendingFor.
func backfill(eco, from, name string, own, other []*Record, now time.Time) []*Record {
	if isPending(from) {
		return pendingFor(eco, from, name, own, other)
	}
	covered := map[string]bool{}
	for _, r := range own {
		if _, num, ok := strings.Cut(r.ID, "-"); ok {
			covered["#"+num] = true
		}
		for _, a := range r.Aliases {
			covered[a] = true
		}
	}
	key := Normalize(eco, name)
	var out []*Record
	for _, r := range other {
		_, num, ok := strings.Cut(r.ID, "-")
		if !ok || !strings.HasPrefix(r.ID, "ALSA-") || covered["#"+num] {
			continue
		}
		if r.Published.IsZero() || now.Sub(r.Published) < BackfillDelay {
			continue
		}
		cves := 0
		dup := false
		for _, a := range r.Aliases {
			if strings.HasPrefix(a, "CVE-") {
				cves++
				dup = dup || covered[a]
			}
		}
		if cves == 0 || dup {
			continue
		}
		if c := renamed(r, from, eco, key); c != nil {
			out = append(out, c)
		}
	}
	return out
}

// renamed is a copy of r with only its entries for package key of from,
// moved to eco and without AlmaLinux's build suffix; nil if none is left.
func renamed(r *Record, from, eco, key string) *Record {
	strip := func(v string) (string, bool) {
		v = almaSuffixRe.ReplaceAllString(v, "")
		return v, !strings.Contains(v, "alma")
	}
	var aff []Affected
	for _, a := range r.Affected {
		if a.Package.Ecosystem != from || Normalize(from, a.Package.Name) != key {
			continue
		}
		c := Affected{Package: Package{Ecosystem: eco, Name: a.Package.Name}}
		ok := true
		for _, v := range a.Versions {
			s, good := strip(v)
			ok = ok && good
			c.Versions = append(c.Versions, s)
		}
		for _, rg := range a.Ranges {
			nr := Range{Type: rg.Type, Repo: rg.Repo}
			for _, e := range rg.Events {
				var good bool
				e.Introduced, good = strip(e.Introduced)
				ok = ok && good
				e.Fixed, good = strip(e.Fixed)
				ok = ok && good
				e.LastAffected, good = strip(e.LastAffected)
				ok = ok && good
				e.Limit, good = strip(e.Limit)
				ok = ok && good
				nr.Events = append(nr.Events, e)
			}
			c.Ranges = append(c.Ranges, nr)
		}
		if ok {
			aff = append(aff, c)
		}
	}
	if len(aff) == 0 {
		return nil
	}
	c := *r
	c.Aliases = slices.Clone(r.Aliases)
	c.Severity = slices.Clone(r.Severity)
	c.Affected = aff
	return &c
}
