package scan

import (
	"errors"
	"maps"
	"regexp"
	"slices"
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

// eolItem is one install of a runtime line that no longer gets fixes.
type eolItem struct {
	pkg     Package
	runtime string
	advisories.Support
}

// runtimeNames are the runtimes' names in text.
var runtimeNames = map[string]string{"node": "Node.js", "python": "Python", "go": "Go"}

// Homebrew formulas of a runtime line: node, node@22, python@3.12, go,
// go@1.24. The line is in the name when it has one.
var eolFormulaRe = regexp.MustCompile(`^(node|python|go)(?:@([0-9]{1,3}(?:\.[0-9]{1,3})?))?$`)

// findEOL lists the installs of runtimes whose line has no support:
// those of the version managers and Homebrew's formulas. A runtime whose
// calendar was not downloaded is not checked.
func findEOL(db *advisories.DB, in *Input, now time.Time) ([]eolItem, error) {
	cals := map[string]advisories.Calendar{}
	for _, rt := range slices.Sorted(maps.Values(advisories.EOLSources)) {
		c, err := db.EOL(rt)
		switch {
		case errors.Is(err, advisories.ErrNotDownloaded):
			continue
		case err != nil:
			return nil, err
		}
		cals[rt] = c
	}
	var out []eolItem
	seen := map[string]bool{}
	for _, p := range in.Packages {
		rt, version := "", p.Version
		switch {
		case p.Source == "runtime":
			rt = map[string]string{"Node": "node", "CPython": "python", "Go": "go"}[p.Ecosystem]
		case p.Source == "homebrew-formula":
			m := eolFormulaRe.FindStringSubmatch(p.Name)
			if m == nil || m[1] == "python" && m[2] == "" {
				continue // "python" alone is not a formula of a line
			}
			rt = m[1]
			if m[2] != "" {
				version = m[2] + ".0"
				if rt == "node" {
					version = m[2]
				}
			}
		}
		c, ok := cals[rt]
		if !ok || seen[p.Path+"\x00"+rt] {
			continue
		}
		seen[p.Path+"\x00"+rt] = true
		if s := c.Check(version, now); s.Unsupported {
			out = append(out, eolItem{pkg: p, runtime: rt, Support: s})
		}
	}
	return out, nil
}

// eolText says what to do about an install of a line without support:
// there is no command, changing line is the user's call.
func eolText(it eolItem) reason.Reason {
	name := runtimeNames[it.runtime]
	code, args := "eol", []string{name, it.Line}
	if it.Since != "" {
		code, args = code+"_since", append(args, it.Since)
	}
	if it.MoveTo != "" {
		code, args = code+"_move", append(args, name+" "+it.MoveTo)
	}
	return reason.New(code, args...)
}

func eolFixItem(it eolItem) fix.Item {
	p, why := it.pkg, eolText(it)
	return fix.Item{Loc: fix.Location{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Path: p.Path, Source: p.Source,
		Manager: p.Manager, Tap: p.Tap, Owner: p.Owner, Tool: p.Tool},
		Plan: fix.Plan{Kind: fix.Unknown, Unavailable: why.Text, Reason: why.Reason}}
}

// eolFindings is one Warning per runtime line without support, with each
// install as a location.
func eolFindings(res *match.Result, in *Input, items []eolItem, siteIDs []string, now time.Time, baseline *time.Time) []contract.Finding {
	byLine := map[string][]int{}
	for i, it := range items {
		k := "eol:" + it.runtime + ":" + it.Line
		byLine[k] = append(byLine[k], i)
	}
	if len(byLine) == 0 {
		return nil
	}
	var obs []identity.Observation
	for _, c := range slices.Sorted(maps.Keys(byLine)) {
		it := items[byLine[c][0]]
		obs = append(obs, identity.Observation{Subject: identity.Subject{Package: it.runtime, Check: c, Machine: in.Machine},
			Advisories: []identity.Advisory{{ID: c}}})
	}
	ids := identity.Assign(res.Identities, obs, now)
	res.Identities, res.Events = ids.Identities, append(res.Events, ids.Events...)
	minted := map[string]time.Time{}
	for _, id := range ids.Identities {
		minted[id.ID] = id.MintedAt
	}
	a := level.EOL()
	var out []contract.Finding
	for _, as := range ids.Findings {
		first := items[byLine[as.Subject.Check][0]]
		f := contract.Finding{ID: as.ID, Kind: "eol", Package: first.runtime, Check: as.Subject.Check, Machine: as.Subject.Machine,
			Aliases: []string{}, State: findings.Open, Level: a.Level, LevelReasons: slices.Clone(a.Reasons),
			Support: &contract.Support{Line: first.Line, Since: first.Since, MoveTo: first.MoveTo}}
		for _, i := range byLine[as.Subject.Check] {
			it := items[i]
			why := eolText(it)
			f.Locations = append(f.Locations, contract.Location{Machine: in.Machine, Site: siteIDs[i], Path: it.pkg.Path,
				Version: it.pkg.Version, Package: it.pkg.Name, FixKind: "none", CommandUnavailable: why.Text, UnavailableReasons: contract.Reasons(why.Reason),
				Unneeded: unneeded(&it.pkg, nil, nil)})
		}
		f.New = level.New(f.Level, minted[f.ID], baseline)
		out = append(out, f)
	}
	return out
}
