// Package level ranks findings: the level of each finding and
// why, whether it is new with respect to the baseline, whether it
// moves the menu bar icon, and the verdict and counts of a scan.
//
// Everything here is a pure function of its inputs: the same findings,
// advisories and dates always give the same levels.
package level

import (
	"slices"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
)

// Levels, from worst to mildest.
const (
	Urgent  = "urgent"
	Warning = "warning"
	Info    = "info"
)

// Reasons in level_reasons.
const (
	ReasonKEV         = "kev"
	ReasonMalicious   = "malicious"
	ReasonExposed     = "exposed"
	ReasonCritical    = "critical"
	ReasonHigh        = "high"
	ReasonUnscored    = "unscored"
	ReasonDevelopment = "lowered_development"
	ReasonPosture     = "posture"
	ReasonOutdated    = "outdated"
	ReasonEOL         = "eol"
	ReasonRecent      = "recent"
	// ReasonInstallScript: a recent release that brings an install script.
	ReasonInstallScript = "install_script"
	// ReasonWithdrawnRelease: the installed HeedGuard was withdrawn.
	ReasonWithdrawnRelease = "withdrawn_release"
	// ReasonTestData: every location is test data. It keeps its
	// level but never moves the icon.
	ReasonTestData = "test_data"
)

// Severity buckets of CVSS (v3.1 and v4.0 share them) and of GitHub's text
// severity.
const (
	bucketNone = iota
	bucketLow
	bucketModerate
	bucketHigh
	bucketCritical
)

func scoreBucket(s float64) int {
	switch {
	case s >= 9:
		return bucketCritical
	case s >= 7:
		return bucketHigh
	case s >= 4:
		return bucketModerate
	case s > 0:
		return bucketLow
	}
	return bucketNone
}

func textBucket(t string) (int, bool) {
	switch strings.ToUpper(t) {
	case "CRITICAL":
		return bucketCritical, true
	case "HIGH":
		return bucketHigh, true
	case "MODERATE", "MEDIUM":
		return bucketModerate, true
	case "LOW":
		return bucketLow, true
	}
	return 0, false
}

// Severity picks the severity of a group of records (one finding), in the
// order measured on a real Mac:
//
//  1. a CVSS vector of any record of the group: the record's v4.0 vector
//     when it has one (GitHub ranks by it), else its v3; across records,
//     the highest score, so an alias never hides a worse rating;
//  2. else GitHub's text severity (database_specific.severity), the worst;
//  3. else nil: the finding is unscored.
//
// Vectors that do not parse are skipped, as if absent.
func Severity(recs []*advisories.Record) *contract.Severity {
	var best *contract.Severity
	for _, r := range recs {
		vec, score, ok := recordCVSS(r)
		if !ok {
			continue
		}
		if best == nil || score > best.CVSSScore || (score == best.CVSSScore && r.ID < best.From) {
			best = &contract.Severity{CVSSVector: vec, CVSSScore: score, Text: strings.ToUpper(r.DatabaseSpecific.Severity), From: r.ID}
		}
	}
	if best != nil {
		if _, ok := textBucket(best.Text); !ok {
			best.Text = ""
		}
		return best
	}
	bestB := -1
	for _, r := range recs {
		b, ok := textBucket(r.DatabaseSpecific.Severity)
		if ok && (b > bestB || (b == bestB && r.ID < best.From)) {
			bestB = b
			best = &contract.Severity{Text: strings.ToUpper(r.DatabaseSpecific.Severity), From: r.ID}
		}
	}
	return best
}

func recordCVSS(r *advisories.Record) (string, float64, bool) {
	for _, typ := range []string{"CVSS_V4", "CVSS_V3"} {
		for _, s := range r.Severity {
			if s.Type != typ {
				continue
			}
			if sc, err := Score(s.Score); err == nil {
				return s.Score, sc, true
			}
		}
	}
	return "", 0, false
}

// bucketOf is the bucket of a chosen severity: the score when there is one,
// else the text; ok is false for an unscored finding.
func bucketOf(s *contract.Severity) (int, bool) {
	if s == nil {
		return 0, false
	}
	if s.CVSSVector != "" {
		return scoreBucket(s.CVSSScore), true
	}
	return textBucket(s.Text)
}

// Gravity is a finding's place inside its level, worst first: malicious,
// exploited (KEV), exposed to the network, then by severity; without one,
// last. The app sorts its lists the same way.
func Gravity(f contract.Finding) int {
	switch {
	case slices.Contains(f.LevelReasons, ReasonMalicious):
		return 0
	case f.KEV != nil:
		return 1
	case slices.Contains(f.LevelReasons, ReasonExposed):
		return 2
	}
	b, _ := bucketOf(f.Severity)
	return 3 + bucketCritical - b
}

// KEV returns the earliest CISA KEV entry among the IDs and aliases of the
// group, with every ID of the group in the catalog, or nil.
func KEV(recs []*advisories.Record, kev map[string]advisories.KEVEntry) *contract.KEV {
	var out *contract.KEV
	for _, r := range recs {
		for _, id := range append([]string{r.ID}, r.Aliases...) {
			e, ok := kev[id]
			if !ok {
				continue
			}
			if out == nil {
				out = &contract.KEV{Added: e.DateAdded}
			}
			out.Added = min(out.Added, e.DateAdded)
			if !slices.Contains(out.IDs, id) {
				out.IDs = append(out.IDs, id)
			}
		}
	}
	if out != nil {
		slices.Sort(out.IDs)
	}
	return out
}

// Input is what the level of an advisory or malicious finding depends on.
type Input struct {
	Records   []*advisories.Record // the advisory group, as matched
	Malicious bool
	// Exposed: the package belongs to a process listening on a non-local
	// interface on a port other than SSH, is sshd itself, or is a Mac
	// service with sharing on. Servers arrive in F3.
	Exposed bool
	// FixAvailable: a fixed version exists and the finding is not
	// «depends on X». Computed by internal/fix.
	FixAvailable bool
	// Development: every location is a development dependency. One
	// production location is enough not to lower the level.
	Development bool
}

// Assessment is the level of a finding with what it came from.
type Assessment struct {
	Level    string
	Reasons  []string
	Severity *contract.Severity
	KEV      *contract.KEV
}

// Assess applies the level rules, in this order of precedence:
//
//   - a malicious package or an advisory in CISA KEV is Urgent, always: it
//     is not lowered for development nor for lacking a fix;
//   - any other finding without a simple fix (no fix published, or
//     «depends on X») is Info;
//   - a critical advisory on an exposed package is Urgent;
//   - a critical, high or unscored advisory is Warning (an advisory
//     without a score is treated as a Warning);
//   - moderate and low ones are Info;
//   - a development dependency is one level lower than a production one.
func Assess(in Input, kev map[string]advisories.KEVEntry) Assessment {
	a := Assessment{Severity: Severity(in.Records), KEV: KEV(in.Records, kev)}
	if in.Malicious {
		a.Reasons = append(a.Reasons, ReasonMalicious)
	}
	if a.KEV != nil {
		a.Reasons = append(a.Reasons, ReasonKEV)
	}
	if len(a.Reasons) > 0 {
		a.Level = Urgent
		return a
	}
	b, scored := bucketOf(a.Severity)
	switch {
	case !in.FixAvailable:
		a.Level = Info
	case scored && b == bucketCritical && in.Exposed:
		a.Level, a.Reasons = Urgent, []string{ReasonExposed, ReasonCritical}
	case !scored:
		a.Level, a.Reasons = Warning, []string{ReasonUnscored}
	case b == bucketCritical:
		a.Level, a.Reasons = Warning, []string{ReasonCritical}
	case b == bucketHigh:
		a.Level, a.Reasons = Warning, []string{ReasonHigh}
	default:
		a.Level = Info
	}
	if in.Development && a.Level != Info {
		a.Level = lower(a.Level)
		a.Reasons = append(a.Reasons, ReasonDevelopment)
	}
	if a.Reasons == nil {
		a.Reasons = []string{}
	}
	return a
}

func lower(l string) string {
	if l == Urgent {
		return Warning
	}
	return Info
}

// Posture is the level of a failed posture check: a Warning.
// Outdated is the level of the outdated casks and apps: informational, as
// there is no advisory saying the old version is vulnerable.
func Outdated() Assessment {
	return Assessment{Level: Info, Reasons: []string{ReasonOutdated}}
}

// WithdrawnRelease is the level of an installed HeedGuard whose release was
// withdrawn: Urgent, as nothing it says can be trusted.
func WithdrawnRelease() Assessment {
	return Assessment{Level: Urgent, Reasons: []string{ReasonWithdrawnRelease}}
}

// CheckOwnVersion is the check of HeedGuard's own version.
const CheckOwnVersion = "outdated:heedguard"

// NewRelease says whether a finding is only a newer release of HeedGuard:
// nothing is wrong with the installed one, so it is said apart and is in no
// count, nor is having upgraded a problem solved. A withdrawn release is a
// finding like any other.
func NewRelease(f *contract.Finding) bool {
	return f.Check == CheckOwnVersion && !slices.Contains(f.LevelReasons, ReasonWithdrawnRelease)
}

// EOL is the level of a runtime line without support: a Warning, as it
// no longer gets fixes; with no command it does not move the icon.
func EOL() Assessment {
	return Assessment{Level: Warning, Reasons: []string{ReasonEOL}}
}

// Recent is the level of a release published a few days ago: informational, a
// hint and not a proof of anything. With an install script it is a Warning, as
// that is how a hijacked release usually arrives, but never Urgent.
func Recent(script bool) Assessment {
	if script {
		return Assessment{Level: Warning, Reasons: []string{ReasonInstallScript, ReasonRecent}}
	}
	return Assessment{Level: Info, Reasons: []string{ReasonRecent}}
}

func Posture() Assessment {
	return Assessment{Level: Warning, Reasons: []string{ReasonPosture}}
}

// Development reports whether every location of a finding is a development
// dependency. A location with an unknown scope counts as production.
func Development(locs []contract.Location) bool {
	if len(locs) == 0 {
		return false
	}
	for _, l := range locs {
		if l.Scope != "development" {
			return false
		}
	}
	return true
}

// ---------- baseline and icon ----------

// New reports whether a finding is outside the baseline. Before the
// first scan sets the baseline, nothing is new. After it, a finding is new
// when its identity was minted after the baseline. Urgent findings never
// enter the baseline, so they are always new.
func New(level string, mintedAt time.Time, baselineAt *time.Time) bool {
	if level == Urgent {
		return true
	}
	return baselineAt != nil && mintedAt.After(*baselineAt)
}

// Counting reports whether a finding is in a state that can move the icon:
// open, or muted from the CLI while it waits for the app's confirmation
// (silencing a malicious or KEV finding needs it).
func Counting(f *contract.Finding) bool {
	return f.State == "open" || (f.Decision != nil && f.Decision.PendingConfirmation && f.State == "muted")
}

// CountsForIcon applies «what changes the icon» to a finding whose
// level and New are set. An urgent finding always counts. A Warning counts
// only when it is new and at least one location is in the system or in an
// active repo with a direct fix or a lockfile to regenerate. Sites without
// an active flag (global tools, formulas, the system) count as active.
// Test data never counts. A recent release with an install script has no fix
// to apply, but it is worth knowing in time, so an active place is enough.
func CountsForIcon(f *contract.Finding, sites map[string]contract.Site) bool {
	if !Counting(f) || slices.Contains(f.LevelReasons, ReasonTestData) {
		return false
	}
	switch f.Level {
	case Urgent:
		return true
	case Warning:
	default:
		return false
	}
	if !f.New {
		return false
	}
	if f.Kind == "posture" {
		return true
	}
	for _, l := range f.Locations {
		if f.Kind != "recent" && l.FixKind != "direct" && l.FixKind != "regenerate" {
			continue
		}
		if s, ok := sites[l.Site]; ok && s.Active != nil && !*s.Active {
			continue
		}
		return true
	}
	return false
}

// ResolvedWindow is how long resolved findings stay in the file and count
// in the summary.
const ResolvedWindow = 30 * 24 * time.Hour

// Summarize returns the verdict and counts of a findings file. The verdict
// follows the icon: urgent when an urgent finding counts for it, warning
// when a Warning does, clear otherwise.
func Summarize(findings []contract.Finding, packages, notVerifiable int, now time.Time) contract.Summary {
	s := contract.Summary{Verdict: "clear", Packages: packages}
	s.Counts.NotVerifiable = notVerifiable
	for i := range findings {
		f := &findings[i]
		if NewRelease(f) && (f.State == "open" || f.State == "resolved") {
			continue
		}
		switch f.State {
		case "open":
			switch f.Level {
			case Urgent:
				s.Counts.Urgent++
			case Warning:
				s.Counts.Warning++
			default:
				s.Counts.Info++
			}
		case "muted":
			s.Counts.Muted++
		case "accepted":
			s.Counts.Accepted++
		case "resolved":
			if f.ResolvedAt != nil && now.Sub(*f.ResolvedAt) <= ResolvedWindow {
				s.Counts.Resolved++
			}
		}
		if !f.CountsForIcon {
			continue
		}
		if f.Level == Urgent {
			s.Verdict = "urgent"
		} else if s.Verdict == "clear" {
			s.Verdict = "warning"
		}
	}
	return s
}

// Levels in order, worst first, for sorting.
var Order = []string{Urgent, Warning, Info}

// Rank is the position of a level in Order; unknown levels sort last.
func Rank(l string) int {
	if i := slices.Index(Order, l); i >= 0 {
		return i
	}
	return len(Order)
}
