// Package findings builds findings.json: it turns this scan's
// matches into findings, carries them over from the previous file and
// decides their life cycle. A finding that disappears is "resolved" only
// when the inventory shows that something changed on the machine (a new
// version, a removed package); when the same version is still installed,
// the advisory stopped applying and the finding is "withdrawn", without a
// shield. So an old or trimmed advisory copy can never resolve anything.
package findings

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/identity"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/reason"
)

// States of a finding (contract: state).
const (
	Open      = "open"
	Muted     = "muted"
	Accepted  = "accepted"
	Resolved  = "resolved"
	Withdrawn = "withdrawn"
)

// Resolution kinds and withdrawn reasons.
const (
	Upgraded             = "upgraded"
	Removed              = "removed"
	ConfigFixed          = "config_fixed"
	MaliciousUninstalled = "malicious_uninstalled"

	AdvisoryWithdrawn = "advisory_withdrawn"
	NoLongerApplies   = "no_longer_applies"
)

// localMachine is the machine ID of this Mac (scan.Local).
const localMachine = "local"

// Window is how long resolved and withdrawn findings stay in the file;
// after it they live only in the activity log.
const Window = level.ResolvedWindow

// Installed is what this scan's inventory holds: the versions of each
// package at each location of each machine.
type Installed struct {
	m map[string][]string
}

// NewInstalled returns an empty index.
func NewInstalled() *Installed { return &Installed{m: map[string][]string{}} }

func instKey(machine, path, eco, name string) string {
	return machine + "\x00" + path + "\x00" + eco + "\x00" + advisories.Normalize(eco, name)
}

// Add records a package seen by the inventory.
func (in *Installed) Add(machine, path, eco, name, version string) {
	k := instKey(machine, path, eco, name)
	if !slices.Contains(in.m[k], version) {
		in.m[k] = append(in.m[k], version)
	}
}

// Versions of a package at a location, as the inventory saw them.
func (in *Installed) Versions(machine, path, eco, name string) []string {
	return in.m[instKey(machine, path, eco, name)]
}

// Lifecycle is the input of Advance.
type Lifecycle struct {
	// Previous is the last findings.json; nil before the first scan.
	Previous *contract.Findings
	// Current are this scan's findings, from Assemble, all open.
	Current []contract.Finding
	// Installed is this scan's inventory.
	Installed *Installed
	// Past is what was installed and is still remembered: a location that
	// was already gone is judged by it. nil for none.
	Past *Installed
	// Scanned lists the machines whose inventory this scan read in full
	// (status ok). A finding on any other machine is carried over as it
	// was: a machine we could not read proves nothing.
	Scanned map[string]bool
	// Unverified are the checks, as "machine\x00check", that a scanned
	// machine could not verify: their findings are carried over.
	Unverified map[string]bool
	// Unread tells the paths of this Mac that the scan could not read, such
	// as those on a disk that is not connected: a finding with a location
	// there is carried over. nil when everything was read.
	Unread func(path string) bool
	// Events are the identity changes of this match (merged, split).
	Events []identity.Event
	// Withdrawn are the withdrawn records that would affect an installed
	// version (match.Result.Withdrawn).
	Withdrawn []identity.Advisory
	Now       time.Time
}

// Outcome of Advance.
type Outcome struct {
	Findings []contract.Finding
	// Log are the resolution lines for the activity log, without header,
	// time or run.
	Log []contract.Activity
}

// Advance compares this scan with the previous file and returns the
// findings to write: current ones with their history, previous ones that
// were resolved or withdrawn in this scan, and the resolved and withdrawn
// ones still inside the 30-day window.
func Advance(in Lifecycle) Outcome {
	var out Outcome
	var prev []contract.Finding
	if in.Previous != nil {
		prev = in.Previous.Findings
	}

	// Where each previous ID went: itself, the ID that absorbed it, or the
	// IDs it was split into.
	succ := map[string][]string{}
	for _, e := range in.Events {
		switch e.Kind {
		case "merged":
			for _, f := range e.From {
				succ[f] = append(succ[f], e.ID)
			}
		case "split":
			succ[e.ID] = append(succ[e.ID], e.From...)
		}
	}
	current := map[string]int{}
	for i, f := range in.Current {
		current[f.ID] = i
	}
	ancestors := map[string][]*contract.Finding{}
	for i := range prev {
		p := &prev[i]
		seen := false
		for _, id := range append([]string{p.ID}, succ[p.ID]...) {
			if _, ok := current[id]; ok {
				ancestors[id] = append(ancestors[id], p)
				seen = true
			}
		}
		if seen {
			continue
		}
		if f, keep := gone(p, in); keep {
			if f.State == Resolved && p.State != Resolved {
				out.Log = append(out.Log, contract.Activity{Type: "resolution", Finding: f.ID, Resolution: f.Resolution.Kind, Detail: f.Resolution.Detail, DetailReasons: f.Resolution.DetailReasons})
			}
			out.Findings = append(out.Findings, f)
		}
	}

	for _, c := range in.Current {
		c.State = Open
		c.FirstSeen, c.LastSeen = in.Now, in.Now
		c.ResolvedAt, c.Resolution, c.WithdrawnReason = nil, nil, ""
		for _, a := range ancestors[c.ID] {
			if a.FirstSeen.Before(c.FirstSeen) {
				c.FirstSeen = a.FirstSeen
			}
		}
		out.Findings = append(out.Findings, c)
	}
	Sort(out.Findings)
	return out
}

// gone decides what becomes of a previous finding that this scan did not
// see, and whether it stays in the file.
func gone(p *contract.Finding, in Lifecycle) (contract.Finding, bool) {
	f := *p
	f.Locations = slices.Clone(p.Locations)
	switch p.State {
	case Resolved:
		return f, f.ResolvedAt != nil && in.Now.Sub(*f.ResolvedAt) <= Window
	case Withdrawn:
		return f, in.Now.Sub(f.LastSeen) <= Window
	}
	for _, l := range p.Locations {
		if !in.Scanned[l.Machine] {
			return f, true // carried over: its machine was not read
		}
	}
	if p.Machine != "" && !in.Scanned[p.Machine] {
		return f, true
	}

	if p.Check != "" && in.Unverified[p.Machine+"\x00"+p.Check] {
		return f, true
	}
	if in.Unread != nil {
		for _, l := range p.Locations {
			if l.SeenUntil == "" && l.Machine == localMachine && in.Unread(l.Path) && len(in.Installed.Versions(l.Machine, l.Path, p.Ecosystem, p.Package)) == 0 {
				return f, true
			}
		}
	}
	f.CountsForIcon, f.Decision = false, nil
	if p.Kind == "posture" {
		resolve(&f, in.Now, ConfigFixed, reason.New("check_passes"))
		return f, true
	}

	var details []reason.Reason
	upgraded, unchanged := false, false
	for i, l := range f.Locations {
		vs := in.Installed.Versions(l.Machine, l.Path, p.Ecosystem, p.Package)
		if l.SeenUntil != "" {
			vs = nil
			if in.Past != nil && slices.Contains(in.Past.Versions(l.Machine, l.Path, p.Ecosystem, p.Package), l.Version) {
				vs = []string{l.Version}
			}
		}
		switch {
		case len(vs) == 0:
			details = append(details, reason.New("removed_from", l.Path))
		case slices.Contains(vs, l.Version):
			unchanged = true
		default:
			upgraded = true
			nv := highest(p.Ecosystem, vs)
			details = append(details, reason.New("upgraded_in", l.Version, nv, l.Path))
			f.Locations[i].Version = nv
		}
		f.Locations[i].Fixed, f.Locations[i].FixedMajor = "", false
		f.Locations[i].CommandNote, f.Locations[i].CommandNoteReasons = "", nil
		f.Locations[i].Command, f.Locations[i].CommandUnavailable, f.Locations[i].UnavailableReasons = nil, "", nil
	}
	if unchanged {
		// Something is still installed at an affected version as far as
		// the previous scan knew: the advisory changed, not the machine.
		f.State, f.Locations = Withdrawn, p.Locations
		f.WithdrawnReason = NoLongerApplies
		if withdrawnAlias(p.Aliases, in.Withdrawn) {
			f.WithdrawnReason = AdvisoryWithdrawn
		}
		return f, true
	}
	kind := Removed
	switch {
	case p.Kind == "malicious":
		kind = MaliciousUninstalled
		details = append([]reason.Reason{reason.New("credentials_unverified")}, details...)
	case upgraded:
		kind = Upgraded
	}
	resolve(&f, in.Now, kind, details...)
	return f, true
}

func resolve(f *contract.Finding, now time.Time, kind string, details ...reason.Reason) {
	t := now
	f.State, f.ResolvedAt = Resolved, &t
	f.Resolution = &contract.Resolution{Kind: kind}
	f.Resolution.Detail, f.Resolution.DetailReasons = summarize(details)
	f.WithdrawnReason = ""
}

// summarize joins per-location details, at most five.
func summarize(d []reason.Reason) (string, []contract.Reason) {
	if len(d) > 5 {
		d = append(slices.Clone(d[:5]), reason.New("and_more", strconv.Itoa(len(d)-5)))
	}
	var texts []string
	var codes []contract.Reason
	for _, r := range d {
		texts, codes = append(texts, r.Text), append(codes, r.Reason)
	}
	return strings.Join(texts, "; "), codes
}

func withdrawnAlias(aliases []string, w []identity.Advisory) bool {
	for _, a := range w {
		if slices.Contains(aliases, a.ID) {
			return true
		}
		for _, x := range a.Aliases {
			if slices.Contains(aliases, x) {
				return true
			}
		}
	}
	return false
}

// highest returns the highest of the versions, by the ecosystem's order
// when it can compare them, else the last in text order.
func highest(eco string, vs []string) string {
	vs = slices.Clone(vs)
	sort.Strings(vs)
	best := vs[len(vs)-1]
	for _, v := range vs {
		if c, err := compare(eco, v, best); err == nil && c > 0 {
			best = v
		}
	}
	return best
}

// Sort orders findings as the app shows them: open, muted and accepted
// first by level and, inside it, worst first (level.Gravity), then resolved
// and withdrawn, newest first; ties by package and ID.
func Sort(fs []contract.Finding) {
	closed := func(f contract.Finding) bool { return f.State == Resolved || f.State == Withdrawn }
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if closed(a) != closed(b) {
			return !closed(a)
		}
		if !closed(a) && a.Level != b.Level {
			return level.Rank(a.Level) < level.Rank(b.Level)
		}
		if !closed(a) && level.Gravity(a) != level.Gravity(b) {
			return level.Gravity(a) < level.Gravity(b)
		}
		if closed(a) && !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		if a.Package != b.Package {
			return a.Package < b.Package
		}
		return a.ID < b.ID
	})
}
