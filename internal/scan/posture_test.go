package scan

import (
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/agents"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/walk"
)

// A failed rule of the agents' configuration is one posture finding per
// rule, with a location per file, its ID kept across scans, and resolved
// with config_fixed once the rule passes.
func TestPosture(t *testing.T) {
	st := newStore(t)
	db := newDB(st)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	const repo = "/Users/ana/code/app"
	failed := []agents.Failure{
		{Rule: "A2", Agent: "Claude Code", Path: "/Users/ana/.claude/settings.json", Fix: "skipDangerousModePermissionPrompt is true: remove it"},
		{Rule: "A3", Agent: "Claude Code", Path: repo + "/.claude/settings.local.json", Repo: repo, Fix: `permissions.allow has "Bash(curl:*)": remove it`},
		{Rule: "A3", Agent: "Claude Code", Path: "/Users/ana/.claude/settings.json", Fix: `permissions.allow has "Bash": remove it`},
	}
	run := func(at time.Time, p []agents.Failure) *contract.Findings {
		t.Helper()
		in := Input{Version: inputVersion, Machine: Local, Status: "ok", Packages: []Package{},
			Repos: []walk.Repo{{Root: repo, LastActivity: at, Active: true}}, Posture: p}
		rep, err := Evaluate(st, db, &in, Options{EngineVersion: "test", Run: "R-" + at.Format("150405"), Now: at, Full: true})
		if err != nil {
			t.Fatal(err)
		}
		return rep.Findings
	}

	first := run(now, failed)
	byCheck := map[string]contract.Finding{}
	sites := map[string]contract.Site{}
	for _, s := range first.Sites {
		sites[s.ID] = s
	}
	for _, f := range first.Findings {
		if f.Kind != "posture" || f.Machine != Local || f.Level != "warning" || f.State != findings.Open || f.Fix != nil {
			t.Errorf("finding %+v", f)
		}
		byCheck[f.Check] = f
	}
	if len(byCheck) != 2 || len(byCheck["A2"].Locations) != 1 || len(byCheck["A3"].Locations) != 2 {
		t.Fatalf("findings: %+v", first.Findings)
	}
	kinds := map[string]string{}
	for _, l := range byCheck["A3"].Locations {
		if l.Command != nil || l.CommandUnavailable == "" || l.FixKind != "none" {
			t.Errorf("location %+v", l)
		}
		kinds[l.Path] = sites[l.Site].Kind
	}
	if kinds[repo+"/.claude/settings.local.json"] != "repo" || kinds["/Users/ana/.claude/settings.json"] != "system" {
		t.Errorf("site kinds: %v", kinds)
	}

	second := run(now.Add(time.Hour), failed[1:])
	for _, f := range second.Findings {
		switch f.Check {
		case "A2":
			if f.ID != byCheck["A2"].ID || f.State != findings.Resolved || f.Resolution == nil || f.Resolution.Kind != findings.ConfigFixed {
				t.Errorf("A2 after it passes: %+v", f)
			}
		case "A3":
			if f.ID != byCheck["A3"].ID || f.State != findings.Open {
				t.Errorf("A3 on the second scan: %+v", f)
			}
		}
	}
}
