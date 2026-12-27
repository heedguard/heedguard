// Package match crosses the inventory with the local advisory copy:
// which advisories affect which installed versions, grouped
// into one finding per package and alias group, each with its stable ID and
// its locations. Nothing here touches the network: the advisories are read
// from the cache that internal/advisories keeps.
//
// Versions are compared with osv-scalibr's per-ecosystem rules; the OSV
// range evaluation is our own (osv-scalibr's stops at the first GIT range of
// an entry). A version or range that cannot be compared is reported as an
// error and never counted as affected or as not affected.
package match

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/identity"
	"github.com/heedguard/heedguard/internal/level"
)

// MaxNotAffected caps the "version not affected" cases logged per run.
const MaxNotAffected = 500

// Source is the advisory copy; *advisories.DB implements it.
type prefetcher interface {
	Prefetch(eco string, names, ids []string) error
}

type Source interface {
	Lookup(eco, name string) ([]*advisories.Record, error)
	Get(eco, id string) (*advisories.Record, error)
}

// Package is one installed version at one location, as the inventory and
// internal/depscope give it.
type Package struct {
	Ecosystem, Name, Version string
	Location                 string
	Relation, Scope          string // from internal/depscope, when known
	// Machine is "" on this Mac, a server's alias otherwise: a server's
	// packages are findings of their own.
	Machine string
	// Past: it is no longer installed. Only what reports it as malware
	// counts, since that may have run.
	Past bool
}

// Location is one place a finding's package is installed at an affected
// version.
type Location struct {
	Machine         string // "" on this Mac
	Path, Version   string
	Relation, Scope string
	// Advisories lists which of the finding's advisories affect this
	// version, sorted.
	Advisories []string
	// Named are the versions the malware reports list when this is not one
	// of them (see named).
	Named []string
}

// Match is one finding: a package and a group of advisories that share IDs
// or aliases, with the locations they affect.
type Match struct {
	ID        string // F-…, from internal/identity
	Ecosystem string
	Package   string // as the advisories index it (PEP 503 for PyPI)
	Records   []*advisories.Record
	Aliases   []string // every ID and alias of the group, sorted
	Malicious bool     // an installed version is malicious, by Malicious
	Machine   string   // a server's alias; "" on this Mac
	Locations []Location
}

// Input of one match run.
type Input struct {
	Packages []Package
	// Stored are the identities in state.json.
	Stored []contract.Identity
	// Changed lists, per ecosystem, the advisory IDs the last update
	// brought (advisories.Result.Changed), for the log's match line.
	Changed map[string][]string
	// KEV is CISA's catalog, by CVE: what is in it counts without a fix.
	KEV map[string]advisories.KEVEntry
	Now time.Time
}

// Result of one match run.
type Result struct {
	Matches []Match
	// Identities is the new registry for state.json.
	Identities []contract.Identity
	Events     []identity.Event
	// Withdrawn are the withdrawn records that would affect an installed
	// version: a finding whose aliases meet them became "advisory
	// withdrawn", not "resolved".
	Withdrawn []identity.Advisory
	// Log is the match line for the activity log, without header, time or
	// run; Muted is left for the decisions.
	Log contract.Activity
	// Unsupported counts installed packages per ecosystem with no advisory
	// source; Errors are versions or ranges that could not be compared and
	// ecosystems not downloaded yet.
	Unsupported map[string]int
	Errors      []string
	// Rejected are advisories whose ranges hold versions the ecosystem
	// does not admit: bad data of the advisory, not a failure of the match.
	// They match nothing, and the scan logs each once per version of the
	// record.
	Rejected []Rejected
}

// Rejected is an advisory left out of the match, and why.
type Rejected struct {
	ID       string
	Modified time.Time
	Reason   string
}

type subjectKey struct{ eco, key, machine string }

type inst struct {
	pkg *Package // into Input.Packages: a copy per package would double them
	v   version
}

type hit struct {
	rec  *advisories.Record
	locs []int // indexes into pkgs
}

// Run matches every package against src.
func Run(src Source, in Input) Result {
	res := Result{Unsupported: map[string]int{}}
	errSeen := map[string]bool{}
	rejectedSeen := map[string]bool{}
	addErr := func(s string) {
		if !errSeen[s] && len(res.Errors) < 1000 {
			errSeen[s] = true
			res.Errors = append(res.Errors, s)
		}
	}

	// Installed packages by subject. Every version is checked, but only
	// those of subjects with advisories are kept parsed: most packages have
	// none, and a parsed version takes far more memory than its text.
	bySubject := map[subjectKey][]inst{}
	notDownloaded := map[string]bool{}
	for i := range in.Packages {
		p := &in.Packages[i]
		if !advisories.IsKnown(p.Ecosystem) {
			res.Unsupported[p.Ecosystem]++
			continue
		}
		if _, err := parseVersion(p.Ecosystem, p.Version); err != nil {
			addErr(fmt.Sprintf("%s %s %q at %s: %v", p.Ecosystem, p.Name, p.Version, p.Location, err))
			continue
		}
		k := subjectKey{p.Ecosystem, advisories.Normalize(p.Ecosystem, p.Name), p.Machine}
		bySubject[k] = append(bySubject[k], inst{pkg: p})
	}
	parse := func(k subjectKey) {
		for i := range bySubject[k] {
			in := &bySubject[k][i]
			in.v, _ = parseVersion(in.pkg.Ecosystem, in.pkg.Version) // checked above
		}
	}
	keys := make([]subjectKey, 0, len(bySubject))
	for k := range bySubject {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].eco != keys[j].eco {
			return keys[i].eco < keys[j].eco
		}
		if keys[i].key != keys[j].key {
			return keys[i].key < keys[j].key
		}
		return keys[i].machine < keys[j].machine
	})

	// A source that can read many records at once does it now, one shard
	// at a time (advisories.DB.Prefetch), instead of keeping every shard it
	// touches.
	if pf, ok := src.(prefetcher); ok {
		names := map[string][]string{}
		for _, k := range keys {
			if n := names[k.eco]; len(n) == 0 || n[len(n)-1] != k.key {
				names[k.eco] = append(n, k.key)
			}
		}
		for eco := range in.Changed {
			if _, ok := names[eco]; !ok {
				names[eco] = nil
			}
		}
		ecos := make([]string, 0, len(names))
		for eco := range names {
			ecos = append(ecos, eco)
		}
		sort.Strings(ecos)
		for _, eco := range ecos {
			if err := pf.Prefetch(eco, names[eco], in.Changed[eco]); errors.Is(err, advisories.ErrNotDownloaded) {
				notDownloaded[eco] = true
				addErr(fmt.Sprintf("advisories for %s not downloaded yet", eco))
			} else if err != nil {
				addErr(fmt.Sprintf("%s: %v", eco, err))
			}
		}
	}

	// A package on several servers is looked up once.
	type lk struct {
		recs []*advisories.Record
		err  error
	}
	last, lastKey := lk{}, [2]string{}
	lookup := func(eco, key string) ([]*advisories.Record, error) {
		if lastKey != [2]string{eco, key} {
			recs, err := src.Lookup(eco, key)
			last, lastKey = lk{recs, err}, [2]string{eco, key}
		}
		return last.recs, last.err
	}
	kev := in.KEV // the loops below name a package in
	hits := map[subjectKey][]hit{}
	withdrawn := map[string]identity.Advisory{}
	var obs []identity.Observation
	for _, k := range keys {
		// A source may answer for some packages of an ecosystem it never
		// downloaded (the scan canary), so each package is asked; the
		// source remembers the missing ecosystem.
		recs, err := lookup(k.eco, k.key)
		if errors.Is(err, advisories.ErrNotDownloaded) {
			if !notDownloaded[k.eco] {
				notDownloaded[k.eco] = true
				addErr(fmt.Sprintf("advisories for %s not downloaded yet", k.eco))
			}
			continue
		}
		if err != nil {
			addErr(fmt.Sprintf("%s %s: %v", k.eco, k.key, err))
			continue
		}
		if len(recs) == 0 {
			continue
		}
		parse(k)
		var subjectHits []hit
		for _, r := range recs {
			var locs []int
			for i, in := range bySubject[k] {
				// The installed version is valid (checked above): what
				// cannot be compared is the advisory's.
				ok, err := affects(r, k.eco, k.key, in.pkg.Version, in.v)
				if err != nil {
					if !rejectedSeen[r.ID] {
						rejectedSeen[r.ID] = true
						res.Rejected = append(res.Rejected, Rejected{ID: r.ID, Modified: r.Modified, Reason: err.Error()})
					}
					continue
				}
				ok = ok && (!in.pkg.Past || Malicious(r, k.eco, k.key, in.pkg.Version))
				if ok && distroRules(k.eco) != "" {
					// A distribution's advisory counts once it has a fix:
					// before, it has no command for the user.
					// Severe ones count without it too.
					fixed, ferr := FixedVersion([]*advisories.Record{r}, k.eco, k.key, in.pkg.Version)
					ok = ferr == nil && (fixed != "" || severeWithoutFix(k.eco, k.key, r, kev))
				}
				if ok {
					locs = append(locs, i)
				}
			}
			if len(locs) == 0 {
				continue
			}
			if r.Withdrawn != nil {
				withdrawn[r.ID] = identity.Advisory{ID: r.ID, Aliases: slices.Clone(r.Aliases)}
				continue
			}
			subjectHits = append(subjectHits, hit{r, locs})
		}
		if len(subjectHits) == 0 {
			continue
		}
		hits[k] = subjectHits
		o := identity.Observation{Subject: identity.Subject{Ecosystem: k.eco, Package: k.key, Machine: k.machine}}
		for _, h := range subjectHits {
			o.Advisories = append(o.Advisories, identity.Advisory{ID: h.rec.ID, Aliases: h.rec.Aliases})
		}
		obs = append(obs, o)
	}

	ids := identity.Assign(in.Stored, obs, in.Now)
	res.Identities, res.Events = ids.Identities, ids.Events
	for _, a := range ids.Findings {
		k := subjectKey{a.Subject.Ecosystem, a.Subject.Package, a.Subject.Machine}
		m := Match{ID: a.ID, Ecosystem: k.eco, Package: k.key, Machine: k.machine, Aliases: a.Aliases}
		perLoc, reports := map[int][]string{}, map[int][]*advisories.Record{}
		for _, h := range hits[k] {
			if !slices.Contains(a.Advisories, h.rec.ID) {
				continue
			}
			m.Records = append(m.Records, h.rec)
			for _, i := range h.locs {
				if Malicious(h.rec, k.eco, k.key, bySubject[k][i].pkg.Version) {
					m.Malicious = true
					reports[i] = append(reports[i], h.rec)
				}
				perLoc[i] = append(perLoc[i], h.rec.ID)
			}
		}
		sort.Slice(m.Records, func(i, j int) bool { return m.Records[i].ID < m.Records[j].ID })
		for i, advs := range perLoc {
			p := bySubject[k][i].pkg
			sort.Strings(advs)
			m.Locations = append(m.Locations, Location{Machine: p.Machine, Path: p.Location, Version: p.Version, Relation: p.Relation, Scope: p.Scope, Advisories: advs,
				Named: named(reports[i], k.eco, k.key, p.Version)})
		}
		sort.Slice(m.Locations, func(i, j int) bool {
			if m.Locations[i].Path != m.Locations[j].Path {
				return m.Locations[i].Path < m.Locations[j].Path
			}
			return m.Locations[i].Version < m.Locations[j].Version
		})
		// Gemfile.lock lists a gem once per platform: one place to fix.
		m.Locations = slices.CompactFunc(m.Locations, func(a, b Location) bool {
			return a.Machine == b.Machine && a.Path == b.Path && a.Version == b.Version && a.Relation == b.Relation && a.Scope == b.Scope
		})
		res.Matches = append(res.Matches, m)
	}
	sort.Slice(res.Matches, func(i, j int) bool {
		a, b := res.Matches[i], res.Matches[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		if a.Machine != b.Machine {
			return a.Machine < b.Machine
		}
		return a.Records[0].ID < b.Records[0].ID // records are sorted by ID
	})
	for _, w := range withdrawn {
		res.Withdrawn = append(res.Withdrawn, w)
	}
	sort.Slice(res.Withdrawn, func(i, j int) bool { return res.Withdrawn[i].ID < res.Withdrawn[j].ID })

	res.Log = logLine(src, in, bySubject, hits, addErr)
	return res
}

// severeWithoutFix says whether an advisory without a fix is a finding all
// the same, on every distribution: one it rates high or critical (Debian
// and Alpine do not rate), whose CVSS is critical or that is in CISA KEV.
// The rest are thousands, and heedguard check answers for them. So it does
// for what Debian does not take for a security problem.
func severeWithoutFix(eco, key string, r *advisories.Record, kev map[string]advisories.KEVEntry) bool {
	recs := []*advisories.Record{r}
	if level.KEV(recs, kev) != nil {
		return true
	}
	if slices.ContainsFunc(r.Affected, func(a advisories.Affected) bool {
		return a.Package.Ecosystem == eco && advisories.Normalize(eco, a.Package.Name) == key && a.Specific.Urgency == advisories.Unimportant
	}) {
		return false
	}
	switch r.DatabaseSpecific.Severity {
	case "HIGH", "CRITICAL":
		return true
	}
	s := level.Severity(recs)
	return s != nil && s.CVSSScore >= 9
}

// logLine says what happened to the advisories the last update brought:
// not installed, installed at a version they do not affect, or affecting.
func logLine(src Source, in Input, bySubject map[subjectKey][]inst, hits map[subjectKey][]hit, addErr func(string)) contract.Activity {
	l := contract.Activity{Type: "match", NotInstalled: map[string]int{}}
	onMachines := map[[2]string][]subjectKey{}
	for k := range bySubject {
		onMachines[[2]string{k.eco, k.key}] = append(onMachines[[2]string{k.eco, k.key}], k)
	}
	for _, ks := range onMachines {
		sort.Slice(ks, func(i, j int) bool { return ks[i].machine < ks[j].machine })
	}
	ecos := make([]string, 0, len(in.Changed))
	for eco := range in.Changed {
		ecos = append(ecos, eco)
	}
	sort.Strings(ecos)
	for _, eco := range ecos {
		ids := slices.Clone(in.Changed[eco])
		sort.Strings(ids)
		for _, id := range slices.Compact(ids) {
			r, err := src.Get(eco, id)
			if err != nil {
				addErr(fmt.Sprintf("%s %s: %v", eco, id, err))
				continue
			}
			if r == nil || r.Withdrawn != nil {
				continue
			}
			l.NewAdvisories++
			installed, affecting := false, false
			var notAff []contract.NotAffected
			for _, key := range packagesOf(r, eco) {
				for _, k := range onMachines[[2]string{eco, key}] {
					insts := bySubject[k]
					if len(insts) == 0 {
						continue
					}
					installed = installed || slices.ContainsFunc(insts, func(in inst) bool { return !in.pkg.Past })
					hitLocs := map[int]bool{}
					for _, h := range hits[k] {
						if h.rec.ID == r.ID {
							affecting = true
							for _, i := range h.locs {
								hitLocs[i] = true
							}
						}
					}
					seen := map[string]bool{}
					for i, in := range insts {
						if in.pkg.Past || hitLocs[i] || seen[in.pkg.Version] {
							continue
						}
						seen[in.pkg.Version] = true
						notAff = append(notAff, contract.NotAffected{Advisory: r.ID, Package: key, Version: in.pkg.Version, Affected: describe(r, eco, key)})
					}
				}
			}
			switch {
			case affecting:
				l.Affecting++
			case !installed:
				l.NotInstalled[eco]++
			}
			if !affecting {
				for _, n := range notAff {
					if len(l.VersionNotAffected) < MaxNotAffected {
						l.VersionNotAffected = append(l.VersionNotAffected, n)
					}
				}
			}
		}
	}
	if len(l.NotInstalled) == 0 {
		l.NotInstalled = nil
	}
	return l
}

func packagesOf(r *advisories.Record, eco string) []string {
	var out []string
	for _, a := range r.Affected {
		if a.Package.Ecosystem == eco {
			k := advisories.Normalize(eco, a.Package.Name)
			if !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out
}

// Activities turns the identity events into activity lines: merged and
// split change which decisions apply, so they are logged; minted is not
// (every new finding is minted).
func (r Result) Activities() []contract.Activity {
	var out []contract.Activity
	for _, e := range r.Events {
		if e.Kind != "merged" && e.Kind != "split" {
			continue
		}
		out = append(out, contract.Activity{Type: "identity", Finding: e.ID, Change: e.Kind, From: slices.Clone(e.From)})
	}
	return out
}

// String renders a match for debugging and tests.
func (m Match) String() string {
	var ids []string
	for _, r := range m.Records {
		ids = append(ids, r.ID)
	}
	var locs []string
	for _, l := range m.Locations {
		locs = append(locs, l.Path+"@"+l.Version)
	}
	mal := ""
	if m.Malicious {
		mal = " malicious"
	}
	return fmt.Sprintf("%s %s [%s] %s%s", m.Ecosystem, m.Package, strings.Join(ids, ","), strings.Join(locs, ","), mal)
}
