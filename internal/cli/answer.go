package cli

import (
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/scan"
)

// evidence is what the answer to an advisory is made from.
type evidence struct {
	found      []advisories.Found
	judgements []match.Judgement
	// scanned: there are findings and the inventory they came from.
	scanned bool
	// notRead are the machines the last scan did not read in full, and the
	// configured servers it did not have; notVerif, those with checks that
	// hide installed software from the match.
	notRead, notVerif []string
	// releases are the servers read and the ecosystem of each.
	releases map[string]string
	// onlyFixed are those whose advisories leave out what has no fix.
	onlyFixed map[string]bool
}

// answer decides the one answer to "does this advisory affect me?".
// What affects goes first, even over old data; then
// anything that keeps from knowing; only what is left is "not affected".
func answer(c contract.Check, e evidence) contract.CheckAnswer {
	machine := func(m string) string {
		if m == "" {
			return scan.Local
		}
		return m
	}
	add := func(to *[]string, m string) {
		if !slices.Contains(*to, m) {
			*to = append(*to, m)
		}
	}
	var open, muted, resolved []string
	// The places with a finding that still stands.
	covered := map[[3]string]bool{}
	for _, f := range c.Findings {
		var to *[]string
		switch {
		case f.State == findings.Open, f.Decision != nil && f.Decision.PendingConfirmation:
			to = &open
		case f.State == findings.Muted, f.State == findings.Accepted:
			to = &muted
		case f.State == findings.Resolved:
			to = &resolved
		default:
			continue
		}
		for _, l := range f.Locations {
			add(to, machine(l.Machine))
			if to != &resolved {
				covered[[3]string{machine(l.Machine), f.Ecosystem, advisories.Normalize(f.Ecosystem, f.Package)}] = true
			}
		}
		if len(f.Locations) == 0 {
			add(to, machine(f.Machine))
		}
	}

	by := map[string][]contract.CheckPackage{}
	for _, j := range e.judgements {
		p := contract.CheckPackage{Machine: machine(j.Package.Machine), Ecosystem: j.Package.Ecosystem, Package: j.Package.Name, Version: j.Package.Version}
		if (j.Verdict == match.Affected || j.Verdict == match.NoFix) && covered[[3]string{p.Machine, p.Ecosystem, advisories.Normalize(p.Ecosystem, p.Package)}] {
			continue
		}
		if !slices.Contains(by[j.Verdict], p) && len(by[j.Verdict]) < 50 {
			by[j.Verdict] = append(by[j.Verdict], p)
		}
	}
	on := func(ps []contract.CheckPackage) []string {
		var ms []string
		for _, p := range ps {
			add(&ms, p.Machine)
		}
		slices.Sort(ms)
		return ms
	}
	say := func(result, reason string, machines []string, ps []contract.CheckPackage) contract.CheckAnswer {
		slices.Sort(machines)
		return contract.CheckAnswer{Result: result, Reason: reason, Machines: machines, Installed: ps}
	}
	undetermined := func(reason string, machines []string, ps []contract.CheckPackage) contract.CheckAnswer {
		return say(contract.AnswerUndetermined, reason, machines, ps)
	}

	switch {
	case len(open) > 0:
		return say(contract.AnswerAffected, "findings", open, nil)
	case len(by[match.NoFix]) > 0:
		return say(contract.AnswerAffected, "no_fix", on(by[match.NoFix]), by[match.NoFix])
	case len(by[match.Affected]) > 0:
		return undetermined("pending_scan", on(by[match.Affected]), by[match.Affected])
	case len(muted) > 0:
		return say(contract.AnswerMuted, "muted", muted, nil)
	case !c.Known:
		return say(contract.AnswerUnknown, "not_in_copy", nil, nil)
	}
	// A withdrawn advisory affects nobody, whatever was read.
	if len(e.found) > 0 && !slices.ContainsFunc(e.found, func(f advisories.Found) bool { return f.Record.Withdrawn == nil }) {
		return say(contract.AnswerNotAffected, "withdrawn", nil, nil)
	}
	switch {
	case !e.scanned:
		return undetermined("no_scan", nil, nil)
	case c.Stale:
		return undetermined("stale", nil, nil)
	case len(e.notRead) > 0:
		return undetermined("not_read", e.notRead, nil)
	case len(e.notVerif) > 0:
		return undetermined("not_verifiable", e.notVerif, nil)
	case len(by[match.NotComparable]) > 0:
		return undetermined("not_comparable", on(by[match.NotComparable]), by[match.NotComparable])
	}

	out := say(contract.AnswerNotAffected, "not_installed", nil, by[match.NotAffected])
	if len(out.Installed) > 0 {
		out.Reason = "version"
	}
	if len(resolved) > 0 {
		out.Reason, out.Machines = "resolved", resolved
	}
	for m, eco := range e.releases {
		has := slices.ContainsFunc(e.found, func(f advisories.Found) bool {
			return f.Ecosystem == eco || slices.Contains(advisories.CompanionsOf(eco), f.Ecosystem)
		})
		if e.onlyFixed[m] && !has {
			out.OnlyFixed = append(out.OnlyFixed, m)
		}
	}
	slices.Sort(out.OnlyFixed)
	return out
}

// hidesSoftware says whether a check that could not run keeps installed
// software out of the match, so that nothing found proves nothing: the
// advisories of a server or a copy not downloaded, and a folder macOS does
// not let the engine read. What never has a source on a Mac (casks, apps)
// is not among them: it would make every answer undetermined.
func hidesSoftware(nv contract.NotVerifiable) bool {
	if nv.Check == "folder" {
		return true
	}
	return strings.HasPrefix(nv.Check, "advisories:") && (nv.Machine != scan.Local || nv.Reason == "not_downloaded")
}

// gather reads what the answer needs: the advisory's records, also those of
// the servers' releases, and the last scan's versions of the packages they
// name.
func gather(cache, id string, f *contract.Findings, servers []contract.Server) (evidence, error) {
	var e evidence
	db := advisories.Open(cache)
	db.Now = clock()
	in, err := scan.LoadHeader(cache)
	if err != nil {
		return e, err
	}
	e.releases, e.onlyFixed = map[string]string{}, map[string]bool{}
	var releases []string
	if in != nil {
		for _, s := range in.Servers {
			if s.Status != "ok" || !advisories.IsKnown(s.Ecosystem) {
				continue
			}
			e.releases[s.ID] = s.Ecosystem
			e.onlyFixed[s.ID] = db.OnlyFixed(s.Ecosystem)
			for _, eco := range append([]string{s.Ecosystem}, advisories.CompanionsOf(s.Ecosystem)...) {
				if !slices.Contains(releases, eco) && !slices.Contains(advisories.Known(), eco) {
					releases = append(releases, eco)
				}
			}
		}
	}
	if e.found, err = db.Find(id, releases...); err != nil {
		return e, err
	}
	if f != nil {
		read := []string{}
		for _, m := range f.Scan.Machines {
			read = append(read, m.ID)
			if m.Status != "ok" {
				e.notRead = append(e.notRead, m.ID)
			}
		}
		for _, s := range servers {
			if !slices.Contains(read, s.Alias) {
				e.notRead = append(e.notRead, s.Alias)
			}
		}
		for _, nv := range f.NotVerifiable {
			if hidesSoftware(nv) && !slices.Contains(e.notVerif, nv.Machine) {
				e.notVerif = append(e.notVerif, nv.Machine)
			}
		}
	}
	e.scanned = f != nil && !f.Scan.FinishedAt.IsZero() && in != nil
	if in == nil || len(e.found) == 0 {
		return e, nil
	}
	// The packages the records name, in their ecosystem and in the
	// releases whose gaps it fills.
	var subjects [][2]string
	for _, x := range e.found {
		for _, a := range x.Record.Affected {
			if a.Package.Ecosystem != x.Ecosystem {
				continue
			}
			for _, eco := range append([]string{x.Ecosystem}, advisories.BackfillFor(x.Ecosystem)...) {
				subjects = append(subjects, [2]string{eco, a.Package.Name})
			}
		}
	}
	scoped, err := scan.LoadScoped(cache, scan.SubjectScope(subjects))
	if err != nil || scoped == nil {
		return e, err
	}
	pkgs := make([]match.Package, 0, len(scoped.Packages))
	for _, p := range scoped.Packages {
		pkgs = append(pkgs, match.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Location: p.Path, Machine: p.Machine})
	}
	e.judgements, err = match.Judge(db, id, pkgs)
	return e, err
}
