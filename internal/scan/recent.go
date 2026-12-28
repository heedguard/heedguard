package scan

import (
	"slices"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/identity"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/reason"
)

const day = 24 * time.Hour

// datePublished notes when each package of this Mac was published, if it was
// in the last days (checks.recent_days).
func (in *Input) datePublished(env inventory.Env, days int, now time.Time) {
	if days <= 0 {
		return
	}
	names := map[string]bool{}
	for i := range in.Packages {
		if in.Packages[i].Ecosystem == "npm" {
			names[in.Packages[i].Name] = true
		}
	}
	in.setPublished(inventory.Published(env, names, now.Add(-time.Duration(days)*day), now))
}

// dateFromLists does the same from the registries' lists of new releases, on
// every match: an update may have brought the date of what was read before.
func (in *Input) dateFromLists(cache string, days int, now time.Time) {
	if days <= 0 {
		return
	}
	var ecosystems []string
	for _, eco := range advisories.PublishedEcosystems {
		if slices.ContainsFunc(in.Packages, func(p Package) bool { return p.Machine == "" && p.Ecosystem == eco }) {
			ecosystems = append(ecosystems, eco)
		}
	}
	if len(ecosystems) == 0 {
		return
	}
	since := now.Add(-time.Duration(days) * day)
	dates := advisories.ReadPublished(cache, ecosystems, since)
	for i := range in.Packages {
		p := &in.Packages[i]
		if p.Machine != "" || !slices.Contains(ecosystems, p.Ecosystem) {
			continue
		}
		if at, ok := dates.Of(p.Ecosystem, p.Name, p.Version); ok && at.After(since) {
			p.Published = at
		}
	}
}

// published are the dates already known, for Recheck: it has no time to read
// them again.
func (in *Input) published() map[inventory.Release]time.Time {
	out := map[inventory.Release]time.Time{}
	for i := range in.Packages {
		if p := &in.Packages[i]; !p.Published.IsZero() {
			out[inventory.Release{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}] = p.Published
		}
	}
	return out
}

func (in *Input) setPublished(dates map[inventory.Release]time.Time) {
	if len(dates) == 0 {
		return
	}
	for i := range in.Packages {
		p := &in.Packages[i]
		if p.Machine != "" {
			continue
		}
		if at, ok := dates[inventory.Release{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}]; ok {
			p.Published = at
		}
	}
}

type release struct{ eco, name, version string }

// findRecent are the packages published less than days ago, in order. Test
// inputs are left out, and what is known to be malicious, which says more.
func findRecent(in *Input, res *match.Result, testData []string, days int, now time.Time) []*Package {
	malicious := map[release]bool{}
	for _, m := range res.Matches {
		for _, l := range m.Locations {
			if m.Malicious {
				malicious[release{m.Ecosystem, m.Package, l.Version}] = true
			}
		}
	}
	var out []*Package
	for i := range in.Packages {
		p := &in.Packages[i]
		if p.Published.IsZero() || !now.Before(p.Published.Add(time.Duration(days)*day)) || p.Published.After(now) ||
			malicious[release{p.Ecosystem, p.Name, p.Version}] || testDataOf(p, testData) != findings.NotTestData {
			continue
		}
		out = append(out, p)
	}
	return out
}

func recentFixItem(p *Package, days int, script bool) fix.Item {
	why := recentText(p, days, script)
	return fix.Item{Repo: p.Repo, ModTime: p.ModTime,
		Loc: fix.Location{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Path: p.Path, Source: p.Source,
			Manager: p.Manager, Tap: p.Tap, Owner: p.Owner, Tool: p.Tool, Format: p.Format, Entry: p.Entry},
		Plan: fix.Plan{Kind: fix.Unknown, Unavailable: why.Text, Reason: why.Reason}}
}

func recentText(p *Package, days int, script bool) reason.Reason {
	code := "recent"
	if script {
		code = "recent_script"
	}
	date := func(t time.Time) string { return t.UTC().Format(time.DateOnly) }
	return reason.New(code, date(p.Published), date(p.Published.Add(time.Duration(days)*day)))
}

// withScript are the releases among some packages that bring an install script,
// wherever it was seen: a release is the same everywhere.
func withScript(items []*Package) map[release]bool {
	out, builds := map[release]bool{}, map[string]map[string]bool{}
	for _, p := range items {
		if r := (release{p.Ecosystem, p.Name, p.Version}); !out[r] && hasScript(p, builds) {
			out[r] = true
		}
	}
	return out
}

// recentFindings is one finding per release, with each place as a location.
func recentFindings(res *match.Result, in *Input, items []*Package, scripts map[release]bool, siteIDs []string, days int, now time.Time, baseline *time.Time) []contract.Finding {
	by := map[identity.Subject][]int{}
	var obs []identity.Observation
	for i, p := range items {
		c := "recent:" + p.Version
		s := identity.Subject{Ecosystem: p.Ecosystem, Package: p.Name, Check: c, Machine: in.Machine}
		if by[s] == nil {
			obs = append(obs, identity.Observation{Subject: s, Advisories: []identity.Advisory{{ID: c}}})
		}
		by[s] = append(by[s], i)
	}
	if len(obs) == 0 {
		return nil
	}
	ids := identity.Assign(res.Identities, obs, now)
	res.Identities, res.Events = ids.Identities, append(res.Events, ids.Events...)
	minted := map[string]time.Time{}
	for _, id := range ids.Identities {
		minted[id.ID] = id.MintedAt
	}
	var out []contract.Finding
	for _, as := range ids.Findings {
		first := items[by[as.Subject][0]]
		at, script := first.Published, scripts[release{first.Ecosystem, first.Name, first.Version}]
		a := level.Recent(script)
		f := contract.Finding{ID: as.ID, Kind: "recent", Ecosystem: as.Subject.Ecosystem, Package: as.Subject.Package,
			Aliases: []string{}, State: findings.Open, Level: a.Level, LevelReasons: slices.Clone(a.Reasons), Published: &at}
		for _, i := range by[as.Subject] {
			p := items[i]
			why := recentText(p, days, script)
			f.Locations = append(f.Locations, contract.Location{Machine: in.Machine, Site: siteIDs[i], Path: p.Path, Version: p.Version,
				Relation: p.Entry.Relation, Scope: p.Entry.Scope,
				FixKind: "none", CommandUnavailable: why.Text, UnavailableReasons: contract.Reasons(why.Reason)})
		}
		f.New = level.New(f.Level, minted[f.ID], baseline)
		out = append(out, f)
	}
	return out
}

// forgetRecent drops the findings about recent releases that are no longer
// so: time passed, or the package was changed. Nothing was fixed, so they are
// not resolved.
func forgetRecent(prev *contract.Findings, cur []contract.Finding) {
	if prev == nil {
		return
	}
	still := map[string]bool{}
	for _, f := range cur {
		still[f.ID] = true
	}
	prev.Findings = slices.DeleteFunc(prev.Findings, func(f contract.Finding) bool { return f.Kind == "recent" && !still[f.ID] })
}

// pruneRecent drops the identities of recent releases without a finding: there
// is a new one with every update, and none comes back.
func pruneRecent(ids []contract.Identity, doc []contract.Finding) []contract.Identity {
	have := map[string]bool{}
	for _, f := range doc {
		have[f.ID] = true
	}
	return slices.DeleteFunc(ids, func(id contract.Identity) bool {
		return strings.HasPrefix(id.Check, "recent:") && !have[id.ID]
	})
}
