package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

func TestLogCommand(t *testing.T) {
	d := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(d, "data"), Config: filepath.Join(d, "data"), Cache: filepath.Join(d, "cache")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.Local)
	oldOpen, oldClock := openStore, clock
	openStore = func() (*store.Store, error) { return st, nil }
	clock = func() time.Time { return now }
	t.Cleanup(func() { openStore, clock = oldOpen, oldClock })

	st.Lock()
	secret := "sk-ant-api03-" + strings.Repeat("Zx", 20)
	for i, l := range []contract.Activity{
		{At: now.AddDate(0, 0, -20), Run: "R-a", Type: "error", Source: "kev", Message: "old"},
		{At: now.Add(-time.Hour), Run: "R-b", Type: "error", Source: "osv-npm", Message: "auth failed for " + secret},
	} {
		l.Header = contract.Header{Kind: contract.KindActivity, SchemaVersion: 1}
		if err := st.AppendActivity(l.At.Format("2006-01-02"), l); err != nil {
			t.Fatal(i, err)
		}
	}
	st.Unlock()

	var out, errb bytes.Buffer
	if code := Run([]string{"log"}, &out, &errb); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if got := out.String(); got != now.Add(-time.Hour).Format("2006-01-02 15:04")+"  1 error\n" {
		t.Errorf("text: %q", got)
	}

	out.Reset()
	if code := Run([]string{"log", "--json", "--since", now.AddDate(0, 0, -30).Format("2006-01-02")}, &out, &errb); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || strings.Contains(out.String(), secret) {
		t.Fatalf("json: %s", out.String())
	}
	var a contract.Activity
	if err := json.Unmarshal([]byte(lines[1]), &a); err != nil || a.Kind != "activity" || a.Message != "auth failed for [redacted]" {
		t.Errorf("line %s: %v", lines[1], err)
	}

	for _, bad := range [][]string{{"log", "--since", "yesterday"}, {"log", "extra"}} {
		if code := Run(bad, &out, &errb); code != ExitError {
			t.Errorf("%v: exit %d", bad, code)
		}
	}
}

func TestLogSentToClaude(t *testing.T) {
	d := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(d, "data"), Config: filepath.Join(d, "data"), Cache: filepath.Join(d, "cache")})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.Local)
	oldOpen, oldClock := openStore, clock
	openStore = func() (*store.Store, error) { return st, nil }
	clock = func() time.Time { return now }
	t.Cleanup(func() { openStore, clock = oldOpen, oldClock })

	for _, bad := range [][]string{{"F-7KQ2M9X4BD"}, {"F-7KQ2M9X4BD", "browser"}, {"$(id)", "cli"}, {"F-7KQ\nX", "cli"}, {"F-7KQ2M9X4BD", "x", "cli"}, {"desktop"}} {
		var out, errb bytes.Buffer
		if code := Run(append([]string{"log", "sent-to-claude"}, bad...), &out, &errb); code != ExitError {
			t.Errorf("%q: %d", bad, code)
		}
	}
	var out, errb bytes.Buffer
	if code := Run([]string{"log", "sent-to-claude", "F-7KQ2M9X4BD", "desktop"}, &out, &errb); code != ExitOK {
		t.Fatalf("%d %s", code, errb.String())
	}
	out.Reset()
	Run([]string{"log"}, &out, &errb)
	if !strings.Contains(out.String(), "F-7KQ2M9X4BD sent to Claude (desktop)") {
		t.Errorf("%q", out.String())
	}
	// A group is one line.
	if code := Run([]string{"log", "sent-to-claude", "F-7KQ2M9X4BD", "F-9ZC1WE5YPA", "clipboard"}, &out, &errb); code != ExitOK {
		t.Fatalf("%d %s", code, errb.String())
	}
	out.Reset()
	Run([]string{"log"}, &out, &errb)
	if !strings.Contains(strings.Join(strings.Fields(out.String()), " "), "2 findings sent to Claude (clipboard)") {
		t.Errorf("%q", out.String())
	}
}
