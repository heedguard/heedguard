// Package decisions keeps what the user decided about findings:
// muting one until a date, accepting its risk, or muting a whole
// repo. Decisions live in decisions.json, apart from the findings,
// because a scan cannot regenerate them.
//
// The rules:
//   - an urgent finding can only be muted, for at most 30 days;
//   - a repo can only be muted, and its mute does not cover urgent findings;
//   - a mute ends on its date; a decision reopens when its finding's level
//     rises above the level it was taken at;
//   - muting a malicious or KEV finding from the CLI stays pending until the
//     app confirms it, and meanwhile the finding still moves the icon;
//   - decisions follow their finding when identities merge (through the
//     absorbed IDs) and are copied to every part when one splits.
package decisions

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/identity"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/store"
)

// Actions and statuses (contract).
const (
	Mute       = "mute"
	AcceptRisk = "accept_risk"

	Active              = "active"
	PendingConfirmation = "pending_confirmation"
	Expired             = "expired"
	Reopened            = "reopened"
	Revoked             = "revoked"
)

// Limits of docs/file-formats.md.
const (
	MaxReason     = 500
	MaxUrgentDays = 30
	// Keep is how long closed decisions stay in the file.
	Keep = 90 * 24 * time.Hour
)

// Request is one mute or accept-risk asked for.
type Request struct {
	// Finding is the target finding, as it is now in findings.json; nil
	// for a repo.
	Finding *contract.Finding
	Repo    *contract.RepoRef
	Action  string
	Reason  string
	Until   string // YYYY-MM-DD, local date; required for Mute
	Origin  contract.Origin
}

// ErrInvalid wraps every refusal of New.
var ErrInvalid = errors.New("invalid decision")

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// New checks a request against the rules and returns the decision to
// store. today is the user's local date.
func New(r Request, now time.Time, today string) (contract.Decision, error) {
	d := contract.Decision{Action: r.Action, Until: r.Until, CreatedAt: now.UTC(), Origin: r.Origin, Status: Active}
	reason, err := cleanReason(r.Reason)
	if err != nil {
		return d, err
	}
	d.Reason = reason
	if (r.Finding == nil) == (r.Repo == nil) {
		return d, invalid("a decision targets one finding or one repo")
	}
	switch r.Action {
	case Mute:
		if r.Until == "" {
			return d, invalid("a mute needs a date (--until)")
		}
	case AcceptRisk:
		if r.Until != "" {
			return d, invalid("accepting a risk has no date")
		}
		if r.Repo != nil {
			return d, invalid("a repo can only be muted")
		}
	default:
		return d, invalid("unknown action %q", r.Action)
	}
	days := 0
	if r.Until != "" {
		u, err := time.Parse("2006-01-02", r.Until)
		t, err2 := time.Parse("2006-01-02", today)
		if err != nil || err2 != nil {
			return d, invalid("dates are YYYY-MM-DD")
		}
		days = int(u.Sub(t).Hours() / 24)
		if days < 1 {
			return d, invalid("the date must be after today")
		}
	}
	if r.Repo != nil {
		if !filepath.IsAbs(r.Repo.Path) || filepath.Clean(r.Repo.Path) != r.Repo.Path {
			return d, invalid("the repo path must be absolute and clean")
		}
		d.Target.Repo = r.Repo
	} else {
		f := r.Finding
		switch f.State {
		case "resolved", "withdrawn":
			return d, invalid("%s is %s", f.ID, f.State)
		}
		d.Target.Finding = f.ID
		d.LevelAtDecision = f.Level
		if f.Level == level.Urgent {
			if r.Action == AcceptRisk {
				return d, invalid("an urgent finding can only be muted, for at most %d days", MaxUrgentDays)
			}
			if days > MaxUrgentDays {
				return d, invalid("an urgent finding can be muted for at most %d days", MaxUrgentDays)
			}
		}
		if (f.Kind == "malicious" || f.KEV != nil) && r.Origin.Via != "app" {
			d.Status = PendingConfirmation
		}
	}
	d.ID = NewID()
	return d, nil
}

// cleanReason trims the user's text and refuses what cannot be shown on
// one line safely: control and bidi characters, invalid UTF-8, too long.
func cleanReason(s string) (string, error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return "", invalid("a reason is required (--reason)")
	case !utf8.ValidString(s):
		return "", invalid("the reason is not valid UTF-8")
	case utf8.RuneCountInString(s) > MaxReason:
		return "", invalid("the reason is longer than %d characters", MaxReason)
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == ' ' || r == ' ' {
			return "", invalid("the reason has control characters")
		}
	}
	return s, nil
}

// NewID returns "D-" and 10 characters of Crockford base32.
func NewID() string {
	const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var b [10]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = crockford[b[i]&31]
	}
	return "D-" + string(b[:])
}

// Change is one decision that changed, for the activity log.
type Change struct {
	Decision contract.Decision
	Change   string // created, expired, reopened, revoked, confirmed, inherited
}

// Apply brings the decisions up to date with this scan's findings and
// marks the findings they cover, in place. It returns the decisions to
// store and the changes to log. today is the local date.
func Apply(decs []contract.Decision, fs []contract.Finding, sites []contract.Site, ids []contract.Identity, events []identity.Event, now time.Time, today string) ([]contract.Decision, []Change) {
	var changes []Change
	byID := map[string]int{}
	for i := range fs {
		byID[fs[i].ID] = i
	}
	split := map[string][]string{}
	for _, e := range events {
		if e.Kind == "split" {
			split[e.ID] = e.From
		}
	}

	// Inherit on split, then close what expired or must reopen.
	var out []contract.Decision
	for _, d := range decs {
		out = append(out, d)
		if !open(d) || d.Target.Finding == "" {
			continue
		}
		for _, heir := range split[canonical(ids, d.Target.Finding)] {
			c := d
			c.ID, c.Target = NewID(), contract.Target{Finding: heir}
			out = append(out, c)
			changes = append(changes, Change{c, "inherited"})
		}
	}
	for i := range out {
		d := &out[i]
		if !open(*d) {
			continue
		}
		if ended(*d, today) {
			closeAs(d, Expired, now)
			changes = append(changes, Change{*d, "expired"})
			continue
		}
		if d.Target.Finding == "" {
			continue
		}
		j, ok := byID[canonical(ids, d.Target.Finding)]
		if !ok {
			continue
		}
		if level.Rank(fs[j].Level) < level.Rank(d.LevelAtDecision) {
			closeAs(d, Reopened, now)
			changes = append(changes, Change{*d, "reopened"})
		}
	}

	// Mark the findings: a finding decision first, then a repo mute.
	for i := range sites {
		sites[i].MutedUntil = ""
	}
	siteByID := map[string]*contract.Site{}
	for i := range sites {
		siteByID[sites[i].ID] = &sites[i]
	}
	var repos []contract.Decision
	for _, d := range out {
		if !open(d) {
			continue
		}
		if d.Target.Repo != nil {
			repos = append(repos, d)
			for _, s := range sites {
				if s.Machine == d.Target.Repo.Machine && s.Path == d.Target.Repo.Path && s.Kind == "repo" && d.Until > s.MutedUntil {
					siteByID[s.ID].MutedUntil = d.Until
				}
			}
			continue
		}
		j, ok := byID[canonical(ids, d.Target.Finding)]
		if !ok || !markable(&fs[j]) {
			continue
		}
		mark(&fs[j], d)
	}
	for i := range fs {
		f := &fs[i]
		if f.Decision != nil || !markable(f) || f.Level == level.Urgent || len(f.Locations) == 0 {
			continue
		}
		var cover *contract.Decision
		for _, l := range f.Locations {
			s := siteByID[l.Site]
			cover = nil
			for k := range repos {
				r := &repos[k]
				if s != nil && s.Kind == "repo" && s.Machine == r.Target.Repo.Machine && s.Path == r.Target.Repo.Path {
					cover = r
					break
				}
			}
			if cover == nil {
				break
			}
		}
		if cover != nil {
			mark(f, *cover)
		}
	}

	// Drop closed decisions older than Keep.
	kept := out[:0]
	for _, d := range out {
		if d.ClosedAt == nil || now.Sub(*d.ClosedAt) <= Keep {
			kept = append(kept, d)
		}
	}
	return kept, changes
}

func open(d contract.Decision) bool { return d.Status == Active || d.Status == PendingConfirmation }

// ended: the mute's date has come.
func ended(d contract.Decision, today string) bool {
	return d.Action == Mute && d.Until != "" && d.Until <= today
}

func closeAs(d *contract.Decision, status string, now time.Time) {
	t := now.UTC()
	d.Status, d.ClosedAt = status, &t
}

func markable(f *contract.Finding) bool {
	return f.State == "open" || f.State == "muted" || f.State == "accepted"
}

func mark(f *contract.Finding, d contract.Decision) {
	f.State = "muted"
	if d.Action == AcceptRisk {
		f.State = "accepted"
	}
	f.Decision = &contract.DecisionRef{ID: d.ID, Action: d.Action, Until: d.Until, PendingConfirmation: d.Status == PendingConfirmation}
	if d.Target.Repo != nil {
		f.Decision.Repo = d.Target.Repo.Path
	}
}

func canonical(ids []contract.Identity, id string) string {
	if c := identity.Canonical(ids, id); c != "" {
		return c
	}
	return id
}

// Add stores a new decision. It refuses when the same finding or repo has
// an open one: replacing it would put a malicious finding the user had
// already muted and confirmed back to waiting. today is the local
// date: a mute that ended and no scan has closed yet does not count.
func Add(decs []contract.Decision, d contract.Decision, ids []contract.Identity, today string) ([]contract.Decision, []Change, error) {
	for _, o := range decs {
		if !open(o) || ended(o, today) {
			continue
		}
		same := false
		switch {
		case d.Target.Repo != nil && o.Target.Repo != nil:
			same = *d.Target.Repo == *o.Target.Repo
		case d.Target.Finding != "" && o.Target.Finding != "":
			same = canonical(ids, o.Target.Finding) == canonical(ids, d.Target.Finding)
		}
		if same {
			return nil, nil, fmt.Errorf("%s; to change it, revoke it first: heedguard mute --revoke %s", describe(o), o.ID)
		}
	}
	return append(decs, d), []Change{{d, "created"}}, nil
}

// describe says what an open decision does now.
func describe(d contract.Decision) string {
	what := "already muted until " + d.Until
	if d.Action == AcceptRisk {
		what = "its risk is already accepted"
	}
	if d.Status == PendingConfirmation {
		what += ", waiting for confirmation in the HeedGuard app"
	}
	return what + " (" + d.ID + ")"
}

// Revoke ends an open decision by ID.
func Revoke(decs []contract.Decision, id string, now time.Time) (*Change, error) {
	return closeByID(decs, id, Revoked, now)
}

// Confirm makes a pending decision active (the app's confirmation).
func Confirm(decs []contract.Decision, id string) (*Change, error) {
	i := slices.IndexFunc(decs, func(d contract.Decision) bool { return d.ID == id })
	if i < 0 || decs[i].Status != PendingConfirmation {
		return nil, invalid("%s is not waiting for confirmation", id)
	}
	decs[i].Status = Active
	return &Change{decs[i], "confirmed"}, nil
}

func closeByID(decs []contract.Decision, id, status string, now time.Time) (*Change, error) {
	i := slices.IndexFunc(decs, func(d contract.Decision) bool { return d.ID == id })
	if i < 0 || !open(decs[i]) {
		return nil, invalid("no open decision %s", id)
	}
	closeAs(&decs[i], status, now)
	return &Change{decs[i], status}, nil
}

// Load reads decisions.json; an absent file is an empty list. The caller
// holds the lock.
func Load(s *store.Store) (*contract.Decisions, error) {
	if _, err := s.Migrate(store.DecisionsFile, contract.KindDecisions); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var d contract.Decisions
	err := s.ReadJSON(store.DecisionsFile, contract.KindDecisions, &d)
	if errors.Is(err, fs.ErrNotExist) {
		return &contract.Decisions{Header: header(), Decisions: []contract.Decision{}}, nil
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func header() contract.Header {
	return contract.Header{Kind: contract.KindDecisions, SchemaVersion: contract.Versions[contract.KindDecisions]}
}

// Save writes decisions.json and returns its SHA-256, which the caller
// stores in state.json (docs/file-formats.md, «Changes outside the
// engine»).
func Save(s *store.Store, d *contract.Decisions, now time.Time) (string, error) {
	d.Header, d.UpdatedAt = header(), now.UTC()
	if d.Decisions == nil {
		d.Decisions = []contract.Decision{}
	}
	if err := s.WriteJSON(store.DecisionsFile, d); err != nil {
		return "", err
	}
	return s.SHA256(store.DecisionsFile)
}
