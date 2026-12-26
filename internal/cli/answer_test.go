package cli

import (
	"fmt"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/match"
)

// One answer per case, and never "not affected" over data that is old,
// missing or not verifiable.
func TestAnswer(t *testing.T) {
	finding := func(state, machine string) contract.Finding {
		return contract.Finding{State: state, Ecosystem: "npm", Package: "undici",
			Locations: []contract.Location{{Machine: machine}}}
	}
	pending := finding(findings.Muted, "local")
	pending.Decision = &contract.DecisionRef{PendingConfirmation: true}
	judged := func(verdict, eco, name, machine string) match.Judgement {
		return match.Judgement{Package: match.Package{Ecosystem: eco, Name: name, Version: "1.0.0", Machine: machine}, Verdict: verdict}
	}
	now := time.Now()
	live := advisories.Found{Ecosystem: "npm", Record: &advisories.Record{ID: "GHSA-x"}}
	gone := advisories.Found{Ecosystem: "npm", Record: &advisories.Record{ID: "GHSA-x", Withdrawn: &now}}
	ok := evidence{found: []advisories.Found{live}, scanned: true}
	with := func(e evidence, edit func(*evidence)) evidence { edit(&e); return e }

	for _, c := range []struct {
		name     string
		findings []contract.Finding
		unknown  bool
		stale    bool
		e        evidence
		want     string
	}{
		{"not in the copy", nil, true, false, evidence{scanned: true}, "unknown not_in_copy [] 0 []"},
		{"not in the copy, old data", nil, true, true, evidence{scanned: true}, "unknown not_in_copy [] 0 []"},
		{"nothing installed", nil, false, false, ok, "not_affected not_installed [] 0 []"},
		{"another version", nil, false, false, with(ok, func(e *evidence) {
			e.judgements = []match.Judgement{judged(match.NotAffected, "npm", "undici", "")}
		}), "not_affected version [] 1 []"},
		{"resolved", []contract.Finding{finding(findings.Resolved, "local")}, false, false, ok, "not_affected resolved [local] 0 []"},
		{"withdrawn, nothing read", nil, false, true, evidence{found: []advisories.Found{gone}}, "not_affected withdrawn [] 0 []"},
		{"open", []contract.Finding{finding(findings.Open, "local"), finding(findings.Muted, "web")}, false, false, ok, "affected findings [local] 0 []"},
		{"open, old data", []contract.Finding{finding(findings.Open, "local")}, false, true, ok, "affected findings [local] 0 []"},
		{"muted", []contract.Finding{finding(findings.Muted, "local")}, false, false, ok, "muted muted [local] 0 []"},
		{"accepted", []contract.Finding{finding(findings.Accepted, "web")}, false, false, ok, "muted muted [web] 0 []"},
		{"muted, to be confirmed", []contract.Finding{pending}, false, false, ok, "affected findings [local] 0 []"},
		{"a server without a fix", []contract.Finding{finding(findings.Muted, "local")}, false, false, with(ok, func(e *evidence) {
			e.judgements = []match.Judgement{judged(match.NoFix, "Debian:13", "curl", "pi")}
		}), "affected no_fix [pi] 1 []"},
		{"muted, and the match agrees", []contract.Finding{finding(findings.Muted, "local")}, false, false, with(ok, func(e *evidence) {
			e.judgements = []match.Judgement{judged(match.Affected, "npm", "undici", "")}
		}), "muted muted [local] 0 []"},
		{"accepted without a fix, and the match agrees", []contract.Finding{{State: findings.Accepted, Ecosystem: "Ubuntu:noble", Package: "snapd",
			Locations: []contract.Location{{Machine: "web"}}}}, false, false, with(ok, func(e *evidence) {
			e.judgements = []match.Judgement{judged(match.NoFix, "Ubuntu:noble", "snapd", "web")}
		}), "muted muted [web] 0 []"},
		{"affected without a finding yet", []contract.Finding{finding(findings.Resolved, "local")}, false, false, with(ok, func(e *evidence) {
			e.judgements = []match.Judgement{judged(match.Affected, "npm", "undici", "")}
		}), "undetermined pending_scan [local] 1 []"},
		{"no scan", nil, false, true, evidence{found: []advisories.Found{live}}, "undetermined no_scan [] 0 []"},
		{"old data", nil, false, true, ok, "undetermined stale [] 0 []"},
		{"resolved, old data", []contract.Finding{finding(findings.Resolved, "local")}, false, true, ok, "undetermined stale [] 0 []"},
		{"a server not read", nil, false, false, with(ok, func(e *evidence) { e.notRead = []string{"web", "db"} }), "undetermined not_read [db web] 0 []"},
		{"a server without a source", nil, false, false, with(ok, func(e *evidence) { e.notVerif = []string{"web"} }), "undetermined not_verifiable [web] 0 []"},
		{"not comparable", nil, false, false, with(ok, func(e *evidence) {
			e.judgements = []match.Judgement{judged(match.NotComparable, "npm", "undici", ""), judged(match.NotAffected, "npm", "undici", "")}
		}), "undetermined not_comparable [local] 1 []"},
		{"a source with only fixed advisories", nil, false, false, with(ok, func(e *evidence) {
			e.releases = map[string]string{"web": "Ubuntu:noble", "pi": "Debian:13", "alp": "Alpine:v3.20"}
			e.onlyFixed = map[string]bool{"alp": true}
		}), "not_affected not_installed [] 0 [alp]"},
		{"Alma's fills Rocky's", nil, false, false, with(ok, func(e *evidence) {
			e.releases, e.onlyFixed = map[string]string{"web": "Rocky Linux:9"}, map[string]bool{"web": true}
			e.found = []advisories.Found{{Ecosystem: "AlmaLinux:9", Record: &advisories.Record{ID: "ALSA-1"}}}
		}), "not_affected not_installed [] 0 []"},
	} {
		a := answer(contract.Check{Findings: c.findings, Known: !c.unknown, Stale: c.stale}, c.e)
		if got := fmt.Sprint(a.Result, " ", a.Reason, " ", a.Machines, " ", len(a.Installed), " ", a.OnlyFixed); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		if a.Reason != "findings" && a.Reason != "not_in_copy" && checkMessages["answer_"+a.Reason] == "" {
			t.Errorf("%s: no text for %s", c.name, a.Reason)
		}
	}
}

func TestHidesSoftware(t *testing.T) {
	for _, c := range []struct {
		machine, check, reason string
		want                   bool
	}{
		{"web", "advisories:Linux:fedora", "no_source", true},
		{"web", "advisories:Debian:13", "not_downloaded", true},
		{"local", "advisories:npm", "not_downloaded", true},
		{"local", "folder", "not_permitted", true},
		{"local", "advisories:cask", "no_source", false},
		{"web", "posture:S2", "requires_root", false},
		{"local", "kev", "not_downloaded", false},
	} {
		if got := hidesSoftware(contract.NotVerifiable{Machine: c.machine, Check: c.check, Reason: c.reason}); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}
