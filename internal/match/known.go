package match

import (
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/advisories"
)

// Known is every advisory known of one package, to choose among the
// versions that fix a finding the one that the others affect least.
type Known struct {
	recs      []*advisories.Record
	eco, name string
	cands     []string // the versions the records publish as fixed, in order
	hits      map[string]hits
}

// hits is how many records affect a version, and whether one of them marks
// it as malicious.
type hits struct {
	n   int
	bad bool
}

// NewKnown prepares the records of a package. Those that do not name it are
// harmless.
func NewKnown(recs []*advisories.Record, eco, name string) *Known {
	k := &Known{eco: eco, name: name, hits: map[string]hits{}}
	key := advisories.Normalize(eco, name)
	for _, r := range recs {
		if r.Withdrawn != nil {
			continue
		}
		k.recs = append(k.recs, r)
		for _, a := range r.Affected {
			if a.Package.Ecosystem != eco || advisories.Normalize(eco, a.Package.Name) != key {
				continue
			}
			for _, rg := range a.Ranges {
				if rg.Type != "SEMVER" && rg.Type != "ECOSYSTEM" {
					continue
				}
				for _, e := range rg.Events {
					if e.Fixed == "" || prerelease(eco, e.Fixed) || slices.Contains(k.cands, e.Fixed) {
						continue
					}
					if _, err := parseVersion(eco, e.Fixed); err == nil {
						k.cands = append(k.cands, e.Fixed)
					}
				}
			}
		}
	}
	slices.SortFunc(k.cands, func(a, b string) int { c, _ := Compare(eco, a, b); return c })
	return k
}

// Best returns the version to propose where fixed is the lowest that solves
// the finding of recs: the one that the fewest records affect among fixed
// and the later ones that ok admits and recs do not affect; the lowest of
// them on a tie. Never one known to be malicious.
func (k *Known) Best(recs []*advisories.Record, fixed string, ok func(string) bool) string {
	if k == nil {
		return fixed
	}
	best, least := fixed, k.count(fixed).n
	for _, v := range k.cands {
		if least == 0 {
			break
		}
		if c, err := Compare(k.eco, v, fixed); err != nil || c <= 0 || !ok(v) {
			continue
		}
		h := k.count(v)
		if h.n >= least || h.bad {
			continue
		}
		if hit, err := AffectedBy(recs, k.eco, k.name, v); err != nil || hit {
			continue
		}
		best, least = v, h.n
	}
	return best
}

// count looks at a version once: a scan asks for the same ones for every
// finding of the package.
func (k *Known) count(v string) hits {
	h, ok := k.hits[v]
	if !ok {
		for _, r := range k.recs {
			if hit, err := AffectedBy([]*advisories.Record{r}, k.eco, k.name, v); err != nil || hit {
				h.n++
				h.bad = h.bad || Malicious(r, k.eco, k.name, v)
			}
		}
		k.hits[v] = h
	}
	return h
}

// prerelease says whether a published fix is a prerelease, which is not
// proposed over the lowest fixed version. A Go one may be a pseudo-version,
// the only kind some modules have.
func prerelease(eco, v string) bool {
	return eco != "Go" && strings.ContainsFunc(v, func(r rune) bool { return r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' })
}
