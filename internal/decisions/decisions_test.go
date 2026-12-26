package decisions

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/identity"
)

var (
	now   = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	today = "2026-12-11"
	cli   = contract.Origin{Via: "cli", Interactive: true}
)

func finding(id, lvl string) *contract.Finding {
	return &contract.Finding{ID: id, Kind: "advisory", Package: "p", Level: lvl, State: "open",
		Locations: []contract.Location{{Machine: "local", Site: "S-1", Path: "/r/package-lock.json"}}}
}

func TestNewRules(t *testing.T) {
	kev := finding("F-K", "urgent")
	kev.KEV = &contract.KEV{Added: "2026-01-01"}
	mal := finding("F-M", "urgent")
	mal.Kind = "malicious"
	resolved := finding("F-R", "warning")
	resolved.State = "resolved"
	repo := &contract.RepoRef{Machine: "local", Path: "/r"}
	for _, c := range []struct {
		name   string
		req    Request
		err    string
		status string
	}{
		{"mute warning", Request{Finding: finding("F-1", "warning"), Action: Mute, Reason: "later", Until: "2027-03-01"}, "", Active},
		{"accept info", Request{Finding: finding("F-1", "info"), Action: AcceptRisk, Reason: "fixture"}, "", Active},
		{"no reason", Request{Finding: finding("F-1", "info"), Action: Mute, Reason: "  ", Until: "2027-01-01"}, "reason is required", ""},
		{"long reason", Request{Finding: finding("F-1", "info"), Action: Mute, Reason: strings.Repeat("á", 501), Until: "2027-01-01"}, "longer than 500", ""},
		{"control in reason", Request{Finding: finding("F-1", "info"), Action: Mute, Reason: "ok\nrm", Until: "2027-01-01"}, "control", ""},
		{"bidi in reason", Request{Finding: finding("F-1", "info"), Action: Mute, Reason: "ok‮", Until: "2027-01-01"}, "control", ""},
		{"mute without date", Request{Finding: finding("F-1", "info"), Action: Mute, Reason: "x"}, "needs a date", ""},
		{"accept with date", Request{Finding: finding("F-1", "info"), Action: AcceptRisk, Reason: "x", Until: "2027-01-01"}, "has no date", ""},
		{"date today", Request{Finding: finding("F-1", "info"), Action: Mute, Reason: "x", Until: today}, "after today", ""},
		{"bad date", Request{Finding: finding("F-1", "info"), Action: Mute, Reason: "x", Until: "11/12/2027"}, "YYYY-MM-DD", ""},
		{"urgent 30 days", Request{Finding: finding("F-U", "urgent"), Action: Mute, Reason: "x", Until: "2027-01-10"}, "", Active},
		{"urgent 31 days", Request{Finding: finding("F-U", "urgent"), Action: Mute, Reason: "x", Until: "2027-01-11"}, "at most 30 days", ""},
		{"urgent accept", Request{Finding: finding("F-U", "urgent"), Action: AcceptRisk, Reason: "x"}, "only be muted", ""},
		{"kev from cli", Request{Finding: kev, Action: Mute, Reason: "x", Until: "2026-12-20", Origin: cli}, "", PendingConfirmation},
		{"malicious from cli", Request{Finding: mal, Action: Mute, Reason: "x", Until: "2026-12-20", Origin: cli}, "", PendingConfirmation},
		{"malicious from app", Request{Finding: mal, Action: Mute, Reason: "x", Until: "2026-12-20", Origin: contract.Origin{Via: "app"}}, "", Active},
		{"resolved", Request{Finding: resolved, Action: Mute, Reason: "x", Until: "2027-01-01"}, "is resolved", ""},
		{"repo mute", Request{Repo: repo, Action: Mute, Reason: "archived", Until: "2027-06-01"}, "", Active},
		{"repo accept", Request{Repo: repo, Action: AcceptRisk, Reason: "x"}, "only be muted", ""},
		{"repo relative", Request{Repo: &contract.RepoRef{Machine: "local", Path: "r/../x"}, Action: Mute, Reason: "x", Until: "2027-01-01"}, "absolute and clean", ""},
		{"no target", Request{Action: Mute, Reason: "x", Until: "2027-01-01"}, "one finding or one repo", ""},
	} {
		d, err := New(c.req, now, today)
		if c.err != "" {
			if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if err != nil || d.Status != c.status || !strings.HasPrefix(d.ID, "D-") || len(d.ID) != 12 {
			t.Errorf("%s: %+v %v", c.name, d, err)
		}
	}
}

func mustNew(t *testing.T, r Request) contract.Decision {
	t.Helper()
	d, err := New(r, now, today)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestApplyMarksExpiresAndReopens(t *testing.T) {
	mute := mustNew(t, Request{Finding: finding("F-1", "info"), Action: Mute, Reason: "x", Until: "2026-12-20"})
	accept := mustNew(t, Request{Finding: finding("F-2", "info"), Action: AcceptRisk, Reason: "x"})
	fs := []contract.Finding{*finding("F-1", "info"), *finding("F-2", "info")}
	decs, ch := Apply([]contract.Decision{mute, accept}, fs, nil, nil, nil, now, today)
	if fs[0].State != "muted" || fs[0].Decision.ID != mute.ID || fs[1].State != "accepted" || len(ch) != 0 {
		t.Fatalf("%+v %+v", fs, ch)
	}
	// The level rises (it enters KEV): the acceptance reopens.
	fs = []contract.Finding{*finding("F-1", "info"), *finding("F-2", "urgent")}
	decs, ch = Apply(decs, fs, nil, nil, nil, now, today)
	if fs[1].State != "open" || fs[1].Decision != nil || len(ch) != 1 || ch[0].Change != "reopened" || decs[1].Status != Reopened {
		t.Fatalf("reopen %+v %+v", fs[1], ch)
	}
	// The date arrives: the mute expires.
	later := now.Add(9 * 24 * time.Hour)
	fs = []contract.Finding{*finding("F-1", "info")}
	decs, ch = Apply(decs, fs, nil, nil, nil, later, "2026-12-20")
	if fs[0].State != "open" || len(ch) != 1 || ch[0].Change != "expired" || decs[0].ClosedAt == nil {
		t.Fatalf("expire %+v %+v", fs[0], ch)
	}
	// Closed decisions leave the file after 90 days.
	decs, _ = Apply(decs, nil, nil, nil, nil, later.Add(91*24*time.Hour), "2027-03-21")
	if len(decs) != 0 {
		t.Errorf("kept %+v", decs)
	}
}

func TestPendingStillCountsForIcon(t *testing.T) {
	f := finding("F-K", "urgent")
	f.KEV = &contract.KEV{Added: "2026-01-01"}
	d := mustNew(t, Request{Finding: f, Action: Mute, Reason: "x", Until: "2026-12-20", Origin: cli})
	fs := []contract.Finding{*f}
	Apply([]contract.Decision{d}, fs, nil, nil, nil, now, today)
	if fs[0].State != "muted" || !fs[0].Decision.PendingConfirmation {
		t.Fatalf("%+v", fs[0])
	}
	decs := []contract.Decision{d}
	if c, err := Confirm(decs, d.ID); err != nil || c.Change != "confirmed" || decs[0].Status != Active {
		t.Fatalf("%v %+v", err, decs[0])
	}
	if _, err := Confirm(decs, d.ID); err == nil {
		t.Error("confirmed twice")
	}
}

// Decisions follow merges (absorbed IDs) and splits (every part inherits).
func TestIdentityChanges(t *testing.T) {
	d := mustNew(t, Request{Finding: finding("F-OLD", "warning"), Action: Mute, Reason: "x", Until: "2027-01-01"})
	ids := []contract.Identity{{ID: "F-KEEP", Absorbed: []string{"F-OLD"}}}
	fs := []contract.Finding{*finding("F-KEEP", "warning")}
	Apply([]contract.Decision{d}, fs, nil, ids, nil, now, today)
	if fs[0].State != "muted" || fs[0].Decision.ID != d.ID {
		t.Fatalf("merge %+v", fs[0])
	}

	d = mustNew(t, Request{Finding: finding("F-A", "warning"), Action: AcceptRisk, Reason: "x"})
	fs = []contract.Finding{*finding("F-A", "warning"), *finding("F-B", "warning"), *finding("F-C", "info")}
	decs, ch := Apply([]contract.Decision{d}, fs, nil, nil, []identity.Event{{Kind: "split", ID: "F-A", From: []string{"F-B", "F-C"}}}, now, today)
	if len(decs) != 3 || len(ch) != 2 || ch[0].Change != "inherited" {
		t.Fatalf("split %+v %+v", decs, ch)
	}
	for _, f := range fs {
		if f.State != "accepted" {
			t.Errorf("split: %s is %s", f.ID, f.State)
		}
	}
	// The heirs keep the level the decision was taken at: if one is worse
	// later, only that one reopens.
	fs = []contract.Finding{*finding("F-A", "warning"), *finding("F-B", "urgent"), *finding("F-C", "info")}
	_, ch = Apply(decs, fs, nil, nil, nil, now, today)
	if len(ch) != 1 || ch[0].Decision.Target.Finding != "F-B" || fs[1].State != "open" || fs[0].State != "accepted" {
		t.Errorf("heir reopen %+v", ch)
	}
}

func TestRepoMute(t *testing.T) {
	d := mustNew(t, Request{Repo: &contract.RepoRef{Machine: "local", Path: "/r"}, Action: Mute, Reason: "archived", Until: "2027-02-01"})
	sites := []contract.Site{{ID: "S-1", Machine: "local", Kind: "repo", Path: "/r"}, {ID: "S-2", Machine: "local", Kind: "repo", Path: "/other"}}
	inRepo := *finding("F-1", "warning")
	urgent := *finding("F-2", "urgent")
	both := *finding("F-3", "warning")
	both.Locations = append(both.Locations, contract.Location{Machine: "local", Site: "S-2"})
	fs := []contract.Finding{inRepo, urgent, both}
	Apply([]contract.Decision{d}, fs, sites, nil, nil, now, today)
	if fs[0].State != "muted" || fs[0].Decision.ID != d.ID {
		t.Errorf("in repo %+v", fs[0])
	}
	if fs[1].State != "open" {
		t.Errorf("urgent muted by a repo mute: %+v", fs[1])
	}
	if fs[2].State != "open" {
		t.Errorf("finding also elsewhere muted: %+v", fs[2])
	}
	if sites[0].MutedUntil != "2027-02-01" || sites[1].MutedUntil != "" {
		t.Errorf("sites %+v", sites)
	}
}

func TestAddRefusesASecondAndRevoke(t *testing.T) {
	a := mustNew(t, Request{Finding: finding("F-1", "info"), Action: Mute, Reason: "x", Until: "2027-01-01"})
	b := mustNew(t, Request{Finding: finding("F-1", "info"), Action: AcceptRisk, Reason: "y"})
	if _, _, err := Add([]contract.Decision{a}, b, nil, today); err == nil || !strings.Contains(err.Error(), a.ID) {
		t.Fatalf("a second decision: %v", err)
	}
	// A mute whose date has come does not stop a new one, even before a
	// scan closes it.
	if _, _, err := Add([]contract.Decision{a}, b, nil, "2027-01-01"); err != nil {
		t.Errorf("after its date: %v", err)
	}
	decs, ch, err := Add(nil, b, nil, today)
	if err != nil || len(decs) != 1 || len(ch) != 1 || ch[0].Change != "created" {
		t.Fatalf("%+v %+v %v", decs, ch, err)
	}
	if c, err := Revoke(decs, b.ID, now); err != nil || c.Change != Revoked {
		t.Fatal(err)
	}
	if _, err := Revoke(decs, b.ID, now); err == nil {
		t.Error("revoked twice")
	}
}
