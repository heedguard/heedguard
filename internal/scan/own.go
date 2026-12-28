package scan

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/identity"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/reason"
)

// ownCheck is the check of HeedGuard's own version: a newer release is
// informational, and a withdrawn one that is installed, Urgent.
const (
	ownCheck  = level.CheckOwnVersion
	ownName   = "HeedGuard"
	ownBundle = "dev.heedguard.app"
	ownCask   = "heedguard"
)

// ownItem is the installed HeedGuard when it is not the one to have.
type ownItem struct {
	path, version string
	latest        string // empty when no release is safe to install
	withdrawn     bool
	plan          fix.Plan
}

// executable is a seam for the tests.
var executable = os.Executable

// findOwn compares the running engine's version with the list of releases.
// It is nil when there is nothing to say, and ErrNotDownloaded without a list.
func findOwn(db *advisories.DB, in *Input, version string) (*ownItem, error) {
	rel, err := db.Releases()
	if err != nil {
		return nil, err
	}
	it := &ownItem{version: version, latest: rel.Latest, withdrawn: slices.Contains(rel.Withdrawn, version)}
	if !it.withdrawn && !advisories.Newer(rel.Latest, version) {
		return nil, nil
	}
	cask := false
	for _, p := range in.Packages {
		switch {
		case p.Machine != "":
		case p.Ecosystem == "Homebrew-cask" && p.Name == ownCask:
			cask = true
		case p.Ecosystem == "macOS-app" && p.Name == ownBundle && it.path == "":
			it.path = p.Path
		}
	}
	if it.path == "" {
		it.path = ownPath()
	}
	unavailable := func(r reason.Reason) fix.Plan {
		return fix.Plan{Kind: fix.Unknown, Unavailable: r.Text, Reason: r.Reason}
	}
	switch {
	case it.latest == "":
		it.plan = unavailable(reason.New("own_no_release"))
	case cask:
		it.plan = fix.UpgradeCask(ownCask)
	default:
		it.plan = unavailable(reason.New("own_no_cask", it.latest))
	}
	return it, nil
}

// ownPath is the running engine's bundle, or the engine itself outside one.
func ownPath() string {
	p, err := executable()
	if err != nil {
		return ownName
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	if i := strings.Index(p, ".app/Contents/MacOS/"); i >= 0 {
		return p[:i+len(".app")]
	}
	return p
}

func (it *ownItem) fixItem() fix.Item {
	return fix.Item{Loc: fix.Location{Path: it.path, Name: ownName, Source: "macos-app"}, Plan: it.plan}
}

func ownFinding(res *match.Result, in *Input, it *ownItem, siteID string, now time.Time, baseline *time.Time) []contract.Finding {
	if it == nil {
		return nil
	}
	ids := identity.Assign(res.Identities, []identity.Observation{{Subject: identity.Subject{Check: ownCheck, Machine: in.Machine},
		Advisories: []identity.Advisory{{ID: ownCheck}}}}, now)
	res.Identities, res.Events = ids.Identities, append(res.Events, ids.Events...)
	minted := map[string]time.Time{}
	for _, id := range ids.Identities {
		minted[id.ID] = id.MintedAt
	}
	a := level.Outdated()
	if it.withdrawn {
		a = level.WithdrawnRelease()
	}
	var out []contract.Finding
	for _, as := range ids.Findings {
		out = append(out, contract.Finding{ID: as.ID, Kind: "outdated", Ecosystem: advisories.Releases, Package: ownName, Check: ownCheck, Machine: in.Machine,
			Aliases: []string{}, State: findings.Open, Level: a.Level, LevelReasons: slices.Clone(a.Reasons),
			New: level.New(a.Level, minted[as.ID], baseline),
			Locations: []contract.Location{{Machine: in.Machine, Site: siteID, Path: it.path, Version: it.version, Package: ownName, Latest: it.latest,
				FixKind: it.plan.Kind, Command: it.plan.Command, CommandUnavailable: it.plan.Unavailable, UnavailableReasons: contract.Reasons(it.plan.Reason)}}})
	}
	return out
}

// checksOwn says whether to check HeedGuard's own version: a local build
// has none to compare.
func checksOwn(cfg contract.Config, version string) bool {
	return cfg.Checks.OwnVersion && advisories.IsRelease(version)
}

// ownInstalled records the running engine as what is installed where the
// previous finding was. The inventory may be of before the upgrade.
func ownInstalled(inst *findings.Installed, prev *contract.Findings, version string) {
	if prev == nil {
		return
	}
	for _, f := range prev.Findings {
		if f.Check != ownCheck {
			continue
		}
		for _, l := range f.Locations {
			inst.Add(l.Machine, l.Path, f.Ecosystem, f.Package, version)
		}
	}
}

// notDownloaded reports a missing list of releases, and only that.
func notDownloaded(err error) bool { return errors.Is(err, advisories.ErrNotDownloaded) }
