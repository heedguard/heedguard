package match

import (
	"errors"
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/advisories"
)

// What an advisory means for one installed version.
const (
	NotAffected   = "not_affected"
	Affected      = "affected"
	NoFix         = "no_fix"         // a distribution's, affected, without a fix: no finding unless severe on Ubuntu
	NotComparable = "not_comparable" // the advisory's range or the version
)

// Judgement is what the records of one advisory say of an installed
// version.
type Judgement struct {
	Package Package
	Verdict string
}

// Judge says, for each installed version, what the advisory id means for
// it, with the same rules as Run but keeping what Run leaves out without a
// finding (heedguard check). Packages that no record of the advisory
// names give nothing; withdrawn records do not count. When several records
// name a package, the gravest counts.
func Judge(src Source, id string, pkgs []Package) ([]Judgement, error) {
	rank := []string{NotAffected, NotComparable, NoFix, Affected}
	is := func(s string) bool { return strings.EqualFold(s, id) }
	var out []Judgement
	for _, p := range pkgs {
		if !advisories.IsKnown(p.Ecosystem) {
			continue
		}
		key := advisories.Normalize(p.Ecosystem, p.Name)
		recs, err := src.Lookup(p.Ecosystem, key)
		if errors.Is(err, advisories.ErrNotDownloaded) {
			continue // the scan reports it as not verifiable
		}
		if err != nil {
			return nil, err
		}
		worst := -1
		for _, r := range recs {
			if r.Withdrawn != nil || !is(r.ID) && !slices.ContainsFunc(r.Aliases, is) {
				continue
			}
			worst = max(worst, slices.Index(rank, judge(r, p, key)))
		}
		if worst >= 0 {
			out = append(out, Judgement{p, rank[worst]})
		}
	}
	return out, nil
}

func judge(r *advisories.Record, p Package, key string) string {
	v, err := parseVersion(p.Ecosystem, p.Version)
	if err != nil {
		return NotComparable
	}
	hit, err := affects(r, p.Ecosystem, key, p.Version, v)
	switch {
	case err != nil:
		return NotComparable
	case !hit:
		return NotAffected
	case distroRules(p.Ecosystem) == "":
		return Affected
	}
	if fixed, err := FixedVersion([]*advisories.Record{r}, p.Ecosystem, key, p.Version); err != nil || fixed == "" {
		return NoFix
	}
	return Affected
}
