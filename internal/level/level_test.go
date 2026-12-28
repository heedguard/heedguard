package level

import (
	"slices"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
)

const (
	v4Crit  = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" // 9.3
	v4High  = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N" // 8.7
	v4Mod   = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N" // 6.9
	v3Crit  = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"                    // 9.8
	v3High  = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"                    // 7.5
	v3Mod   = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"                    // 5.3
	v3Zero  = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"                    // 0.0
	garbage = "CVSS:3.1/AV:N/rm -rf"
)

func rec(id string, aliases []string, text string, vecs ...string) *advisories.Record {
	r := &advisories.Record{ID: id, Aliases: aliases}
	for _, v := range vecs {
		typ := "CVSS_V3"
		if v[5] == '4' {
			typ = "CVSS_V4"
		}
		r.Severity = append(r.Severity, advisories.Severity{Type: typ, Score: v})
	}
	r.DatabaseSpecific.Severity = text
	return r
}

var kevList = map[string]advisories.KEVEntry{
	"CVE-2021-0001": {CVE: "CVE-2021-0001", DateAdded: "2022-03-01"},
	"CVE-2021-0002": {CVE: "CVE-2021-0002", DateAdded: "2021-11-03"},
}

// One row per level rule, with the precedences.
func TestAssess(t *testing.T) {
	crit := []*advisories.Record{rec("GHSA-c", nil, "", v3Crit)}
	high := []*advisories.Record{rec("GHSA-h", nil, "", v3High)}
	mod := []*advisories.Record{rec("GHSA-m", nil, "", v3Mod)}
	none := []*advisories.Record{rec("PYSEC-1", nil, "")}
	inKEV := []*advisories.Record{rec("GHSA-k", []string{"CVE-2021-0001"}, "", v3Mod)}
	for _, c := range []struct {
		name    string
		in      Input
		level   string
		reasons []string
	}{
		// Malicious and KEV: always urgent, whatever else.
		{"malicious", Input{Records: none, Malicious: true}, Urgent, []string{"malicious"}},
		{"malicious, development, no fix", Input{Records: none, Malicious: true, Development: true}, Urgent, []string{"malicious"}},
		{"kev through an alias, moderate", Input{Records: inKEV, FixAvailable: true}, Urgent, []string{"kev"}},
		{"kev, development, no fix", Input{Records: inKEV, Development: true}, Urgent, []string{"kev"}},
		{"malicious and kev", Input{Records: inKEV, Malicious: true}, Urgent, []string{"malicious", "kev"}},
		// Critical and exposed.
		{"critical exposed", Input{Records: crit, Exposed: true, FixAvailable: true}, Urgent, []string{"exposed", "critical"}},
		{"critical exposed, development", Input{Records: crit, Exposed: true, FixAvailable: true, Development: true}, Warning, []string{"exposed", "critical", "lowered_development"}},
		{"critical exposed, no fix", Input{Records: crit, Exposed: true}, Info, []string{}},
		{"high exposed", Input{Records: high, Exposed: true, FixAvailable: true}, Warning, []string{"high"}},
		// High or critical with a fix.
		{"critical", Input{Records: crit, FixAvailable: true}, Warning, []string{"critical"}},
		{"high", Input{Records: high, FixAvailable: true}, Warning, []string{"high"}},
		{"high, development", Input{Records: high, FixAvailable: true, Development: true}, Info, []string{"high", "lowered_development"}},
		{"high, no fix", Input{Records: high}, Info, []string{}},
		{"critical, no fix, development", Input{Records: crit, Development: true}, Info, []string{}},
		// Unscored is treated as a Warning.
		{"unscored", Input{Records: none, FixAvailable: true}, Warning, []string{"unscored"}},
		{"unscored, development", Input{Records: none, FixAvailable: true, Development: true}, Info, []string{"unscored", "lowered_development"}},
		{"unscored, no fix", Input{Records: none}, Info, []string{}},
		{"only an unparseable vector is unscored", Input{Records: []*advisories.Record{rec("GHSA-x", nil, "", garbage)}, FixAvailable: true}, Warning, []string{"unscored"}},
		// The rest is Info.
		{"moderate", Input{Records: mod, FixAvailable: true}, Info, []string{}},
		{"moderate, development", Input{Records: mod, FixAvailable: true, Development: true}, Info, []string{}},
		{"score 0.0 is scored, not unscored", Input{Records: []*advisories.Record{rec("GHSA-z", nil, "", v3Zero)}, FixAvailable: true}, Info, []string{}},
		// Text severity when there is no vector.
		{"text HIGH", Input{Records: []*advisories.Record{rec("GHSA-t", nil, "HIGH")}, FixAvailable: true}, Warning, []string{"high"}},
		{"text MODERATE", Input{Records: []*advisories.Record{rec("GHSA-t", nil, "MODERATE")}, FixAvailable: true}, Info, []string{}},
		{"unknown text is unscored", Input{Records: []*advisories.Record{rec("GHSA-t", nil, "SEVERE")}, FixAvailable: true}, Warning, []string{"unscored"}},
		// The vector wins over the text, and the alias over silence.
		{"vector over text", Input{Records: []*advisories.Record{rec("GHSA-v", nil, "CRITICAL", v3Mod)}, FixAvailable: true}, Info, []string{}},
		{"score from an alias", Input{Records: []*advisories.Record{rec("GO-1", nil, ""), rec("GHSA-a", nil, "", v3High)}, FixAvailable: true}, Warning, []string{"high"}},
		{"worst record of the group", Input{Records: []*advisories.Record{rec("GHSA-a", nil, "", v3Mod), rec("PYSEC-2", nil, "", v3Crit)}, FixAvailable: true}, Warning, []string{"critical"}},
		{"v4 over v3 within a record", Input{Records: []*advisories.Record{rec("GHSA-b", nil, "", v3Crit, v4Mod)}, FixAvailable: true}, Info, []string{}},
		{"v4 critical over v3 moderate", Input{Records: []*advisories.Record{rec("GHSA-b", nil, "", v3Mod, v4Crit)}, FixAvailable: true}, Warning, []string{"critical"}},
		{"bad v4 falls back to v3", Input{Records: []*advisories.Record{rec("GHSA-b", nil, "", "CVSS:4.0/AV:N", v3High)}, FixAvailable: true}, Warning, []string{"high"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := Assess(c.in, kevList)
			if a.Level != c.level || !slices.Equal(a.Reasons, c.reasons) {
				t.Errorf("got %s %v, want %s %v", a.Level, a.Reasons, c.level, c.reasons)
			}
		})
	}
}

func TestSeverityAndKEV(t *testing.T) {
	recs := []*advisories.Record{
		rec("PYSEC-9", []string{"CVE-2021-0001"}, "", v3High),
		rec("GHSA-9", []string{"CVE-2021-0002"}, "high", v4Crit),
	}
	s := Severity(recs)
	if s == nil || s.CVSSVector != v4Crit || s.CVSSScore != 9.3 || s.Text != "HIGH" || s.From != "GHSA-9" {
		t.Errorf("severity %+v", s)
	}
	if k := KEV(recs, kevList); k == nil || k.Added != "2021-11-03" || len(k.IDs) == 0 {
		t.Errorf("kev %+v: want the earliest date", k)
	}
	if s := Severity([]*advisories.Record{rec("A", nil, "LOW"), rec("B", nil, "CRITICAL")}); s == nil || s.Text != "CRITICAL" || s.From != "B" || s.CVSSVector != "" {
		t.Errorf("text %+v", s)
	}
	if s := Severity([]*advisories.Record{rec("A", nil, "")}); s != nil {
		t.Errorf("unscored %+v", s)
	}
	if KEV(recs, nil) != nil {
		t.Error("kev without a catalog")
	}
}

func TestDevelopment(t *testing.T) {
	dev, prod, unknown := contract.Location{Scope: "development"}, contract.Location{Scope: "production"}, contract.Location{}
	for _, c := range []struct {
		locs []contract.Location
		want bool
	}{
		{nil, false},
		{[]contract.Location{dev}, true},
		{[]contract.Location{dev, dev}, true},
		{[]contract.Location{dev, prod}, false}, // the worst location decides
		{[]contract.Location{dev, unknown}, false},
	} {
		if got := Development(c.locs); got != c.want {
			t.Errorf("%v: %v", c.locs, got)
		}
	}
}

func TestNew(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		level  string
		minted time.Time
		base   *time.Time
		want   bool
	}{
		{Warning, base, nil, false},                   // no baseline yet: the first scan sets it
		{Warning, base, &base, false},                 // in the baseline
		{Warning, base.Add(-time.Hour), &base, false}, // older
		{Warning, base.Add(time.Second), &base, true}, // after it
		{Info, base.Add(time.Hour), &base, true},      // after it
		{Urgent, base, &base, true},                   // urgents stay out of the baseline
		{Urgent, base, nil, true},                     // even on the first scan
		{Urgent, base.Add(-time.Hour), &base, true},
	} {
		if got := New(c.level, c.minted, c.base); got != c.want {
			t.Errorf("%s %v %v: %v", c.level, c.minted, c.base, got)
		}
	}
}

func TestCountsForIcon(t *testing.T) {
	yes, no := true, false
	sites := map[string]contract.Site{
		"active":   {ID: "active", Kind: "repo", Active: &yes},
		"inactive": {ID: "inactive", Kind: "repo", Active: &no},
		"global":   {ID: "global", Kind: "global"},
	}
	loc := func(site, fix string) contract.Location { return contract.Location{Site: site, FixKind: fix} }
	f := func(level, state string, isNew bool, locs ...contract.Location) contract.Finding {
		return contract.Finding{Kind: "advisory", Level: level, State: state, New: isNew, Locations: locs}
	}
	pending := f(Urgent, "muted", true, loc("inactive", "none"))
	pending.Decision = &contract.DecisionRef{Action: "mute", PendingConfirmation: true}
	confirmed := f(Urgent, "muted", true, loc("active", "direct"))
	confirmed.Decision = &contract.DecisionRef{Action: "mute"}
	testUrgent := f(Urgent, "open", true, loc("active", "direct"))
	testUrgent.LevelReasons = []string{ReasonMalicious, ReasonTestData}
	for _, c := range []struct {
		name string
		f    contract.Finding
		want bool
	}{
		{"urgent, anywhere", f(Urgent, "open", true, loc("inactive", "none")), true},
		{"urgent muted from the CLI, pending", pending, true},
		{"urgent muted", confirmed, false},
		{"urgent in test data", testUrgent, false},
		{"warning, new, active repo, direct", f(Warning, "open", true, loc("active", "direct")), true},
		{"warning, new, active repo, regenerate", f(Warning, "open", true, loc("active", "regenerate")), true},
		{"warning, new, global tool", f(Warning, "open", true, loc("global", "direct")), true},
		{"warning in the baseline", f(Warning, "open", false, loc("active", "direct")), false},
		{"warning, inactive repo", f(Warning, "open", true, loc("inactive", "direct")), false},
		{"warning, a declared range must change", f(Warning, "open", true, loc("active", "range")), false},
		{"warning, fix unknown", f(Warning, "open", true, loc("active", "unknown")), false},
		{"warning, one good location is enough", f(Warning, "open", true, loc("inactive", "direct"), loc("active", "range"), loc("global", "regenerate")), true},
		{"warning, accepted", f(Warning, "accepted", true, loc("active", "direct")), false},
		{"warning, resolved", f(Warning, "resolved", true, loc("active", "direct")), false},
		{"info never", f(Info, "open", true, loc("active", "direct")), false},
		{"recent with a script", contract.Finding{Kind: "recent", Level: Warning, State: "open", New: true, Locations: []contract.Location{loc("active", "none")}}, true},
		{"recent with a script, inactive repo", contract.Finding{Kind: "recent", Level: Warning, State: "open", New: true, Locations: []contract.Location{loc("inactive", "none")}}, false},
		{"posture, new", contract.Finding{Kind: "posture", Level: Warning, State: "open", New: true}, true},
		{"posture in the baseline", contract.Finding{Kind: "posture", Level: Warning, State: "open"}, false},
	} {
		if got := CountsForIcon(&c.f, sites); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestSummarize(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	old, recent := now.Add(-31*24*time.Hour), now.Add(-29*24*time.Hour)
	fs := []contract.Finding{
		{Level: Info, State: "open"},
		{Level: Warning, State: "open"},
		{Level: Warning, State: "muted"},
		{Level: Info, State: "accepted"},
		{Level: Info, State: "resolved", ResolvedAt: &recent},
		{Level: Info, State: "resolved", ResolvedAt: &old},
		{Level: Info, State: "withdrawn"},
	}
	s := Summarize(fs, 1200, 7, now)
	want := contract.Summary{Verdict: "clear", Packages: 1200, Counts: contract.Counts{Warning: 1, Info: 1, Muted: 1, Accepted: 1, Resolved: 1, NotVerifiable: 7}}
	if s != want {
		t.Errorf("got %+v\nwant %+v", s, want)
	}
	fs[1].CountsForIcon = true
	if v := Summarize(fs, 0, 0, now).Verdict; v != "warning" {
		t.Errorf("verdict %s", v)
	}
	fs = append(fs, contract.Finding{Level: Urgent, State: "open", CountsForIcon: true})
	if s := Summarize(fs, 0, 0, now); s.Verdict != "urgent" || s.Counts.Urgent != 1 {
		t.Errorf("%+v", s)
	}
}
