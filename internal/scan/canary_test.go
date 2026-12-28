package scan

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/store"
)

// The canary is found with no advisories downloaded at all: its record
// lives only in memory.
func TestCanaryFound(t *testing.T) {
	if err := canary(t.TempDir(), advisories.Open(t.TempDir()), time.Now()); err != nil {
		t.Fatal(err)
	}
}

// Breaking any stage of the pipeline makes the run fail with ErrCanary,
// log why, and leave findings.json as it was.
func TestCanaryBreaksTheRun(t *testing.T) {
	stages := []struct {
		name, stage string
		do          func(v any)
	}{
		{"lockfile not read", "inventory", func(v any) { v.(*Input).Packages = nil }},
		{"scope lost", "inventory", func(v any) {
			for i := range v.(*Input).Packages {
				v.(*Input).Packages[i].Entry.Relation = "unknown"
			}
		}},
		{"version misread", "inventory", func(v any) {
			for i := range v.(*Input).Packages {
				v.(*Input).Packages[i].Version = "0.0.0-canary.2"
			}
		}},
		{"no match", "match", func(v any) { v.(*assessed).cur = nil }},
		{"no fix command", "match", func(v any) {
			for i := range v.(*assessed).cur {
				for j := range v.(*assessed).cur[i].Locations {
					v.(*assessed).cur[i].Locations[j].Command = nil
				}
			}
		}},
		{"level lowered", "match", func(v any) {
			for i := range v.(*assessed).cur {
				v.(*assessed).cur[i].Level = "info"
			}
		}},
		{"summary wrong", "output", func(v any) { v.(*contract.Findings).Summary.Verdict = "clear" }},
	}
	for _, c := range stages {
		t.Run(c.name, func(t *testing.T) {
			old := breakStage
			t.Cleanup(func() { breakStage = old })
			breakStage = func(stage string, v any) {
				if stage == c.stage {
					c.do(v)
				}
			}
			st := newStore(t)
			now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
			before := findings.Build(findings.Document{EngineVersion: "before"}, nil, now.Add(-time.Hour))
			st.Lock()
			findings.Write(st, before)
			st.Unlock()
			in := Input{Version: inputVersion, Machine: Local, Status: "ok", Packages: []Package{}}
			_, err := Evaluate(st, newDB(st), &in, Options{EngineVersion: "test", Run: "R-1", Now: now, Full: true})
			if !errors.Is(err, ErrCanary) {
				t.Fatalf("Evaluate: %v, want ErrCanary", err)
			}
			f, _ := findings.Read(st)
			if f == nil || f.EngineVersion != "before" {
				t.Error("findings.json changed")
			}
			if _, err := os.Stat(filepath.Join(st.Paths.Data, store.StateFile)); err == nil {
				t.Error("state.json written")
			}
			lines, _ := st.ReadActivity(now.Local().Format("2006-01-02"))
			if len(lines) != 1 || !strings.Contains(string(lines[0]), `"source":"canary"`) {
				t.Errorf("log: %s", lines)
			}
		})
	}
}

// The canary leaves no trace in what a scan writes.
func TestCanaryNotInOutput(t *testing.T) {
	st := newStore(t)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	in := Input{Version: inputVersion, Machine: Local, Status: "ok", Packages: []Package{}}
	rep, err := Evaluate(st, newDB(st), &in, Options{EngineVersion: "test", Run: "R-1", Now: now, Full: true})
	if err != nil {
		t.Fatal(err)
	}
	f := rep.Findings
	if len(f.Findings) != 0 || len(f.Sites) != 0 || f.Summary.Packages != 0 || f.Summary.Verdict != "clear" {
		t.Errorf("findings: %+v", f)
	}
	var all []byte
	for _, name := range []string{store.FindingsFile, store.StateFile, store.DecisionsFile} {
		b, _ := os.ReadFile(filepath.Join(st.Paths.Data, name))
		all = append(all, b...)
	}
	lines, _ := st.ReadActivity(now.Local().Format("2006-01-02"))
	for _, l := range lines {
		all = append(all, l...)
	}
	if strings.Contains(strings.ToLower(string(all)), "canary") {
		t.Errorf("the canary leaked into the files:\n%s", all)
	}
}
