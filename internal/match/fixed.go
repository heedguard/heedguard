package match

import (
	"slices"

	"github.com/heedguard/heedguard/internal/advisories"
)

// Compare compares two versions of one ecosystem with the same rules as
// the match: -1, 0 or 1, or an error when either is not a valid version.
func Compare(eco, a, b string) (int, error) {
	v, err := parseVersion(eco, a)
	if err != nil {
		return 0, err
	}
	return v.cmp(b)
}

// FixedVersion returns the lowest version above installed that none of the
// records affects, among the fixed events the records publish for the
// package. It is "" when there is none: no fix published, or every
// published fix is still affected by another record of the group.
//
// Taking a candidate from the fixed events and checking it against every
// record, instead of reading one range, handles ranges that reopen, records
// that disagree and lists of versions alike.
func FixedVersion(recs []*advisories.Record, eco, name, installed string) (string, error) {
	key := advisories.Normalize(eco, name)
	cur, err := parseVersion(eco, installed)
	if err != nil {
		return "", err
	}
	var cands []string
	for _, r := range recs {
		for _, a := range r.Affected {
			if a.Package.Ecosystem != eco || advisories.Normalize(eco, a.Package.Name) != key {
				continue
			}
			for _, rg := range a.Ranges {
				if rg.Type != "SEMVER" && rg.Type != "ECOSYSTEM" {
					continue
				}
				for _, e := range rg.Events {
					if e.Fixed != "" && !slices.Contains(cands, e.Fixed) {
						if c, err := cur.cmp(e.Fixed); err == nil && c < 0 {
							cands = append(cands, e.Fixed)
						}
					}
				}
			}
		}
	}
	var sortErr error
	slices.SortFunc(cands, func(a, b string) int {
		c, err := Compare(eco, a, b)
		if err != nil {
			sortErr = err
		}
		return c
	})
	if sortErr != nil {
		return "", sortErr
	}
	for _, f := range cands {
		hit, err := AffectedBy(recs, eco, name, f)
		if err == nil && !hit {
			return f, nil
		}
	}
	return "", nil
}

// AffectedBy says whether any of the records, withdrawn ones aside, affects
// a version of the package.
func AffectedBy(recs []*advisories.Record, eco, name, version string) (bool, error) {
	v, err := parseVersion(eco, version)
	if err != nil {
		return false, err
	}
	for _, r := range recs {
		if r.Withdrawn != nil {
			continue
		}
		if hit, err := affects(r, eco, advisories.Normalize(eco, name), version, v); err != nil || hit {
			return hit, err
		}
	}
	return false, nil
}
