package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/decisions"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/store"
)

type muteEnv struct {
	t        *testing.T
	st       *store.Store
	notified []string
}

func newMuteEnv(t *testing.T) *muteEnv {
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "d"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	e := &muteEnv{t: t, st: st}
	oldStore, oldClock, oldInter, oldNotify, oldApp := openStore, clock, interactive, notify, fromApp
	t.Cleanup(func() {
		openStore, clock, interactive, notify, fromApp = oldStore, oldClock, oldInter, oldNotify, oldApp
	})
	fromApp = func() bool { return false }
	openStore = func() (*store.Store, error) { return st, nil }
	clock = func() time.Time { return time.Date(2026, 12, 11, 10, 0, 0, 0, time.Local) }
	interactive = func() bool { return false }
	notify = func(title, body string) error { e.notified = append(e.notified, title+": "+body); return nil }

	fs := []contract.Finding{
		{ID: "F-7KQ2M9X4BD", Kind: "malicious", Package: "colrs-term", Level: "urgent", State: "open", New: true, Aliases: []string{}, LevelReasons: []string{"malicious"},
			Locations: []contract.Location{{Machine: "local", Site: "S-1", Path: "/r/package-lock.json", FixKind: "direct"}}},
		{ID: "F-9ZC1WE5YPA", Kind: "advisory", Package: "undici", Level: "warning", State: "open", New: true, Aliases: []string{}, LevelReasons: []string{"high"},
			Locations: []contract.Location{{Machine: "local", Site: "S-1", Path: "/r/package-lock.json", FixKind: "direct"}}},
		{ID: "F-9ZD0000000", Kind: "advisory", Package: "x", Level: "info", State: "open", Aliases: []string{}, LevelReasons: []string{},
			Locations: []contract.Location{{Machine: "local", Site: "S-2", Path: "/o/package-lock.json", FixKind: "none"}}},
	}
	tr := true
	doc := findings.Build(findings.Document{EngineVersion: "test", Packages: 10,
		Sites: []contract.Site{{ID: "S-1", Machine: "local", Kind: "repo", Path: "/r", Active: &tr}, {ID: "S-2", Machine: "local", Kind: "repo", Path: "/o", Active: &tr}}}, fs, clock())
	st.Lock()
	if err := findings.Write(st, doc); err != nil {
		t.Fatal(err)
	}
	state := contract.State{Header: contract.Header{Kind: contract.KindState, SchemaVersion: 1}, Identities: []contract.Identity{{ID: "F-9ZC1WE5YPA", Absorbed: []string{"F-1OLD000000"}}}}
	if err := st.WriteJSON(store.StateFile, state); err != nil {
		t.Fatal(err)
	}
	st.Unlock()
	return e
}

func (e *muteEnv) run(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(append([]string{"mute"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func (e *muteEnv) read() (*contract.Findings, *contract.Decisions, contract.State) {
	e.st.Lock()
	defer e.st.Unlock()
	f, err := findings.Read(e.st)
	if err != nil {
		e.t.Fatal(err)
	}
	d, err := decisions.Load(e.st)
	if err != nil {
		e.t.Fatal(err)
	}
	var s contract.State
	e.st.ReadJSON(store.StateFile, contract.KindState, &s)
	return f, d, s
}

func TestMuteFinding(t *testing.T) {
	e := newMuteEnv(t)
	code, out, errOut := e.run("9zc1", "--reason", "Next sprint", "--until", "2027-01-15")
	if code != ExitOK || !strings.Contains(out, "F-9ZC1WE5YPA muted until 2027-01-15") {
		t.Fatalf("%d %q %q", code, out, errOut)
	}
	f, d, s := e.read()
	if f.Findings[1].State != "muted" || f.Summary.Counts.Muted != 1 || f.Summary.Counts.Warning != 0 || f.Findings[1].CountsForIcon {
		t.Errorf("findings %+v %+v", f.Findings[1], f.Summary)
	}
	if len(d.Decisions) != 1 || d.Decisions[0].Origin.Via != "cli" || d.Decisions[0].LevelAtDecision != "warning" {
		t.Errorf("decisions %+v", d.Decisions)
	}
	sum, _ := e.st.SHA256(store.DecisionsFile)
	if s.DecisionsSHA256 == "" || s.DecisionsSHA256 != sum {
		t.Errorf("sha %q %q", s.DecisionsSHA256, sum)
	}
	if len(e.notified) != 0 {
		t.Errorf("notified for a warning")
	}
	// The activity log has the decision.
	lines, _ := e.st.ReadActivity("2026-12-11")
	var a contract.Activity
	if len(lines) != 1 || json.Unmarshal(lines[0], &a) != nil || a.Type != "decision" || a.Change != "created" || a.Decision.ID != d.Decisions[0].ID {
		t.Errorf("log %s", lines)
	}
	// An absorbed ID reaches the same finding, which has a decision: it is
	// refused, says how to revoke it, and changes nothing.
	first := d.Decisions[0].ID
	if code, _, errOut := e.run("F-1OLD000000", "--reason", "fixture", "--accept-risk"); code != ExitError || !strings.Contains(errOut, "already muted until 2027-01-15") || !strings.Contains(errOut, "--revoke "+first) {
		t.Fatalf("%d %q", code, errOut)
	}
	if f, d, _ = e.read(); f.Findings[1].State != "muted" || len(d.Decisions) != 1 || d.Decisions[0].Status != decisions.Active {
		t.Errorf("%+v %+v", f.Findings[1], d.Decisions)
	}
	if code, _, errOut := e.run("--revoke", first); code != ExitOK {
		t.Fatal(errOut)
	}
	if code, out, _ := e.run("F-1OLD000000", "--reason", "fixture", "--accept-risk"); code != ExitOK {
		t.Fatalf("%d %q", code, out)
	}
	if f, d, _ = e.read(); f.Findings[1].State != "accepted" {
		t.Errorf("%+v %+v", f.Findings[1], d.Decisions)
	}
	// Revoke it: the finding is open again.
	if code, _, errOut := e.run("--revoke", d.Decisions[1].ID); code != ExitOK {
		t.Fatal(errOut)
	}
	if f, _, _ = e.read(); f.Findings[1].State != "open" || !f.Findings[1].CountsForIcon {
		t.Errorf("after revoke %+v", f.Findings[1])
	}
}

func TestMuteUrgentFromCLI(t *testing.T) {
	e := newMuteEnv(t)
	if code, _, errOut := e.run("F-7KQ2M9X4BD", "--reason", "x", "--until", "2027-02-01"); code != ExitError || !strings.Contains(errOut, "at most 30 days") {
		t.Fatalf("%d %q", code, errOut)
	}
	code, out, _ := e.run("F-7KQ2M9X4BD", "--reason", "checking with security", "--until", "2026-12-20")
	if code != ExitOK || !strings.Contains(out, "Waiting for confirmation") {
		t.Fatalf("%d %q", code, out)
	}
	if len(e.notified) != 1 || !strings.Contains(e.notified[0], "colrs-term (F-7KQ2M9X4BD)") || !strings.Contains(e.notified[0], "checking with security") {
		t.Errorf("notification %q", e.notified)
	}
	f, _, _ := e.read()
	if f.Findings[0].State != "muted" || !f.Findings[0].Decision.PendingConfirmation || !f.Findings[0].CountsForIcon || f.Summary.Verdict != "urgent" {
		t.Errorf("pending must still count: %+v %+v", f.Findings[0], f.Summary)
	}
}

func TestMuteRepo(t *testing.T) {
	e := newMuteEnv(t)
	if code, _, errOut := e.run("--repo", "/o", "--reason", "archived", "--until", "2027-03-01"); code != ExitOK {
		t.Fatal(errOut)
	}
	f, _, _ := e.read()
	if f.Findings[2].State != "muted" || f.Findings[2].Decision.Repo != "/o" || f.Sites[1].MutedUntil != "2027-03-01" || f.Findings[1].State != "open" {
		t.Errorf("%+v %+v", f.Findings, f.Sites)
	}
}

func TestMuteErrors(t *testing.T) {
	e := newMuteEnv(t)
	for _, c := range []struct {
		args []string
		err  string
	}{
		{[]string{"F-9Z", "--reason", "x", "--until", "2027-01-01"}, "matches 2 findings"},
		{[]string{"F-NOPE", "--reason", "x", "--until", "2027-01-01"}, "no finding"},
		{[]string{"9zc1", "--until", "2027-01-01"}, "reason is required"},
		{[]string{"9zc1", "--reason", "x"}, "needs a date"},
		{[]string{"--repo", "/o", "--reason", "x", "--accept-risk"}, "only be muted"},
		{[]string{"--revoke", "D-NOPE"}, "no open decision"},
		{[]string{"9zc1", "--repo", "/o", "--reason", "x", "--until", "2027-01-01"}, "usage"},
		{[]string{"9zc1", "extra", "--reason", "x"}, "usage"},
	} {
		code, _, errOut := e.run(c.args...)
		if code != ExitError || !strings.Contains(errOut, c.err) {
			t.Errorf("%q: %d %q", c.args, code, errOut)
		}
	}
	if _, d, _ := e.read(); len(d.Decisions) != 0 {
		t.Errorf("refused requests left decisions: %+v", d.Decisions)
	}
	if _, err := os.Stat(filepath.Join(e.st.Paths.Data, store.DecisionsFile)); err == nil {
		t.Error("decisions.json written by a refused request")
	}
}

func TestMuteUrgentNotifiesThroughTheApp(t *testing.T) {
	e := newMuteEnv(t)
	var asked [][]string
	old := appNotify
	t.Cleanup(func() { appNotify = old })
	appNotify = func(args ...string) error { asked = append(asked, args); return nil }
	if code, out, _ := e.run("F-7KQ2M9X4BD", "--reason", "checking", "--until", "2026-12-20"); code != ExitOK {
		t.Fatalf("%d %q", code, out)
	}
	_, d, _ := e.read()
	if len(asked) != 1 || len(asked[0]) != 2 || asked[0][0] != "--notify-muted" || asked[0][1] != d.Decisions[0].ID {
		t.Errorf("app asked %q", asked)
	}
	if len(e.notified) != 0 {
		t.Errorf("osascript too: %q", e.notified)
	}
}

func TestNotifyUrgentKeepsTheExitCode(t *testing.T) {
	var asked [][]string
	old := appNotify
	t.Cleanup(func() { appNotify = old })
	appNotify = func(args ...string) error { asked = append(asked, args); return errors.New("no") }
	if notifyUrgent(2) != 2 || len(asked) != 1 || asked[0][0] != "--notify" {
		t.Errorf("%q", asked)
	}
}

func TestConfirmOnlyFromTheApp(t *testing.T) {
	e := newMuteEnv(t)
	if code, out, _ := e.run("F-7KQ2M9X4BD", "--reason", "checking", "--until", "2026-12-20"); code != ExitOK {
		t.Fatalf("%d %q", code, out)
	}
	_, d, _ := e.read()
	id := d.Decisions[0].ID
	if code, _, errOut := e.run("--confirm", id); code != ExitError || !strings.Contains(errOut, "only the HeedGuard app") {
		t.Fatalf("terminal confirm: %d %q", code, errOut)
	}
	fromApp = func() bool { return true }
	if code, out, errOut := e.run("--confirm", id); code != ExitOK || !strings.Contains(out, id+" confirmed") {
		t.Fatalf("app confirm: %d %q %q", code, out, errOut)
	}
	f, d, _ := e.read()
	if d.Decisions[0].Status != "active" || f.Findings[0].Decision.PendingConfirmation || f.Findings[0].CountsForIcon {
		t.Errorf("after confirm %+v %+v", d.Decisions[0], f.Findings[0])
	}
	var log bytes.Buffer
	Run([]string{"log", "--json"}, &log, io.Discard)
	if !strings.Contains(log.String(), `"change":"confirmed"`) {
		t.Errorf("log %s", log.String())
	}
	// Muted again from the terminal, it stays confirmed.
	fromApp = func() bool { return false }
	if code, _, _ := e.run("F-7KQ2M9X4BD", "--reason", "again", "--until", "2026-12-25"); code != ExitError {
		t.Errorf("muted twice: %d", code)
	}
	if f, d, _ = e.read(); len(d.Decisions) != 1 || f.Findings[0].Decision.PendingConfirmation || f.Findings[0].CountsForIcon {
		t.Errorf("after a second mute %+v %+v", d.Decisions, f.Findings[0])
	}
	fromApp = func() bool { return true }
	// A second confirm has nothing to confirm.
	if code, _, _ := e.run("--confirm", id); code != ExitError {
		t.Errorf("confirmed twice: %d", code)
	}
}

func TestMaliciousMuteFromTheAppIsActive(t *testing.T) {
	e := newMuteEnv(t)
	fromApp = func() bool { return true }
	if code, out, _ := e.run("F-7KQ2M9X4BD", "--reason", "false positive", "--until", "2026-12-20"); code != ExitOK || strings.Contains(out, "Waiting") {
		t.Fatalf("%d %q", code, out)
	}
	_, d, _ := e.read()
	if d.Decisions[0].Status != "active" || d.Decisions[0].Origin.Via != "app" {
		t.Errorf("%+v", d.Decisions[0])
	}
}

// Undoing a mute from the app is logged as the app's.
func TestRevokeFromTheAppIsLogged(t *testing.T) {
	e := newMuteEnv(t)
	if code, _, errOut := e.run("9zc1", "--reason", "by mistake", "--until", "2027-01-15"); code != ExitOK {
		t.Fatal(errOut)
	}
	_, d, _ := e.read()
	fromApp = func() bool { return true }
	if code, _, errOut := e.run("--revoke", d.Decisions[0].ID); code != ExitOK {
		t.Fatal(errOut)
	}
	if f, _, _ := e.read(); f.Findings[1].State != "open" || f.Findings[1].Decision != nil {
		t.Errorf("%+v", f.Findings[1])
	}
	lines, _ := e.st.ReadActivity("2026-12-11")
	var a contract.Activity
	if len(lines) != 2 || json.Unmarshal(lines[1], &a) != nil || a.Change != "revoked" || a.Origin == nil || a.Origin.Via != "app" {
		t.Errorf("log %s", lines)
	}
}
