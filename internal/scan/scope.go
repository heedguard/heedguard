package scan

import (
	"errors"
	"slices"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/store"
)

// Scope is the set of subjects (ecosystem and package) that an advisory
// update can change, so that matching again loads only their packages.
//
// Matching is per subject: a subject's findings depend only on its own
// packages and its own advisory records (and on KEV, for the level). After
// an update the inventory is the same, so:
//
//   - A subject one of whose records changed can change in any way: all its
//     packages are in the scope.
//   - A subject with findings and no changed record has the same matches:
//     its findings must be built again (level, plan, sites), but only the
//     packages at their locations are affected. Those are in the scope.
//   - Every other subject had no findings and still has none.
//
// A nil Scope holds every package.
type Scope struct {
	whole    map[string]bool
	subjects map[string]map[string]bool
	places   map[string]bool
	// paths hold every package there, whatever it is called.
	paths map[string]bool
	// recent are the releases just published, since a moment.
	recent *advisories.PublishedDates
	since  time.Time
}

// AddRecent puts in the scope the packages published in the last days, by the
// registries' lists: an update may have brought their date.
func (s *Scope) AddRecent(cache string, days int, now time.Time) {
	if days > 0 {
		s.since = now.Add(-time.Duration(days) * day)
		s.recent = advisories.ReadPublished(cache, advisories.PublishedEcosystems, s.since)
	}
}

// Has says whether the package is in the scope.
func (s *Scope) Has(eco, name, path, version string) bool {
	if s == nil {
		return true
	}
	if s.recent != nil && slices.Contains(advisories.PublishedEcosystems, eco) {
		if at, ok := s.recent.Of(eco, name, version); ok && at.After(s.since) {
			return true
		}
	}
	key := advisories.Normalize(eco, name)
	return s.whole[eco] || s.subjects[eco][key] || s.places[placeKey(eco, key, path, version)] || s.paths[path]
}

func placeKey(eco, key, path, version string) string {
	return eco + "\x00" + key + "\x00" + path + "\x00" + version
}

func (s *Scope) add(eco, name string) {
	if s.subjects[eco] == nil {
		s.subjects[eco] = map[string]bool{}
	}
	s.subjects[eco][advisories.Normalize(eco, name)] = true
}

// ScopeFor returns what an update can change: the subjects the changed
// records name, and the locations of the findings in findings.json. whole
// are the
// ecosystems whose source changed without saying which records (a full
// download): every package of theirs is in the scope.
func ScopeFor(st *store.Store, db *advisories.DB, changed map[string][]string, whole []string) (*Scope, error) {
	s := &Scope{whole: map[string]bool{}, subjects: map[string]map[string]bool{}, places: map[string]bool{}, paths: map[string]bool{}}
	for _, eco := range whole {
		s.whole[eco] = true
		for _, to := range advisories.BackfillFor(eco) {
			s.whole[to] = true
		}
	}
	// What is outdated is found again on every match, over every cask and
	// app: they are few.
	s.whole["Homebrew-cask"], s.whole["macOS-app"] = true, true
	// The version of macOS decides which apps run and rule C6.
	s.whole[advisories.MacOS] = true
	prev, err := findings.Read(st)
	if err != nil {
		return nil, err
	}
	if prev != nil {
		for _, f := range prev.Findings {
			if f.Kind == "eol" {
				// It names the runtime, not the package installed.
				for _, l := range f.Locations {
					s.paths[l.Path] = true
				}
			}
			if f.Ecosystem == "" || f.Package == "" {
				continue
			}
			key := advisories.Normalize(f.Ecosystem, f.Package)
			for _, l := range f.Locations {
				// On any machine: without its package, a finding of a
				// server would pass for resolved.
				s.places[placeKey(f.Ecosystem, key, l.Path, l.Version)] = true
			}
		}
	}
	for eco, ids := range changed {
		if s.whole[eco] || len(ids) == 0 {
			continue
		}
		// One shard at a time, keeping only these records.
		if err := db.Prefetch(eco, nil, ids); errors.Is(err, advisories.ErrNotDownloaded) {
			continue
		} else if err != nil {
			return nil, err
		}
		for _, id := range ids {
			r, err := db.Get(eco, id)
			if err != nil {
				return nil, err
			}
			if r == nil {
				continue
			}
			for _, a := range r.Affected {
				if a.Package.Ecosystem == eco {
					s.add(eco, a.Package.Name)
					// The releases whose gaps it fills.
					for _, to := range advisories.BackfillFor(eco) {
						s.add(to, a.Package.Name)
					}
				}
			}
		}
	}
	return s, nil
}

// PackageScope holds the packages of one subject, whatever their path and
// version (heedguard check).
func PackageScope(eco, name string) *Scope {
	return SubjectScope([][2]string{{eco, name}})
}

// SubjectScope is PackageScope for several {ecosystem, name} pairs.
func SubjectScope(subjects [][2]string) *Scope {
	s := &Scope{whole: map[string]bool{}, subjects: map[string]map[string]bool{}, places: map[string]bool{}}
	for _, x := range subjects {
		s.add(x[0], x[1])
	}
	return s
}
