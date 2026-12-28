package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/schedule"
)

// A scheduled run reads what changed since the last one, and nothing else.
func TestRunReadsChanges(t *testing.T) {
	l := newLab(t)
	power := schedule.Power{Known: true, Percent: 100}
	oldPower, oldAgent := readPower, newAgent
	t.Cleanup(func() { readPower, newAgent = oldPower, oldAgent })
	readPower = func() schedule.Power { return power }
	newAgent = func() (*schedule.Agent, error) {
		return &schedule.Agent{Home: l.dir, Launchctl: func(...string) ([]byte, error) { return nil, nil }}, nil
	}
	l.run("config", "add-folder", l.tree)
	l.run("update")
	l.run("scan")
	scanned := l.read().Scan.FinishedAt
	after := func(d time.Duration) string { l.now = l.now.Add(d); return l.run("run") }
	const read, all = "Read what changed", "scanning it all"

	if out := after(4 * time.Minute); out != "" {
		t.Errorf("nothing changed: %q", out)
	}

	// A new repo with a flagged package, and another lockfile, in one read.
	var lock string
	for _, x := range l.read().Findings {
		if x.Ecosystem == "npm" && x.State == "open" && strings.HasSuffix(x.Locations[0].Path, "package-lock.json") {
			lock = x.Locations[0].Path
			break
		}
	}
	content, err := os.ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	fresh := filepath.Join(l.tree, "new", "package-lock.json")
	os.MkdirAll(filepath.Join(filepath.Dir(fresh), ".git"), 0o755)
	os.WriteFile(fresh, content, 0o644)
	os.WriteFile(lock, content, 0o644)
	if out := after(4 * time.Minute); strings.Count(out, read) != 1 {
		t.Errorf("changed: %q", out)
	}
	found := false
	for _, x := range l.read().Findings {
		for _, loc := range x.Locations {
			found = found || loc.Path == fresh && x.State == "open"
		}
	}
	if !found {
		t.Error("the new lockfile has no findings")
	}
	if got := l.read().Scan.FinishedAt; !got.Equal(scanned) {
		t.Error("it was a whole scan")
	}
	if out := after(4 * time.Minute); out != "" {
		t.Errorf("read twice: %q", out)
	}

	// Half written: said once, then read when it is finished.
	os.WriteFile(fresh, content[:len(content)/2], 0o644)
	if out := after(4 * time.Minute); !strings.Contains(out, "could not read") {
		t.Errorf("half written: %q", out)
	}
	if out := after(4 * time.Minute); out != "" {
		t.Errorf("half written, again: %q", out)
	}
	os.WriteFile(fresh, content, 0o644)
	if out := after(4 * time.Minute); !strings.Contains(out, read) {
		t.Errorf("finished: %q", out)
	}

	// On battery less often, and not in low power mode.
	power = schedule.Power{Known: true, OnBattery: true, Percent: 80, LowPower: true}
	os.Remove(fresh)
	if out := after(20 * time.Minute); out != "" {
		t.Errorf("low power: %q", out)
	}
	power.LowPower = false
	if out := after(0); !strings.Contains(out, read) {
		t.Errorf("battery, after 20 minutes: %q", out)
	}
	os.WriteFile(fresh, content, 0o644)
	if out := after(4 * time.Minute); out != "" {
		t.Errorf("battery, after 4 minutes: %q", out)
	}
	power.OnBattery = false
	after(0)

	// Turned off, nothing is read until it is on again.
	os.Remove(fresh)
	l.run("config", "set", "schedule.watch", "false")
	if out := after(20 * time.Minute); out != "" {
		t.Errorf("turned off: %q", out)
	}
	l.run("config", "set", "schedule.watch", "true")
	if out := after(4 * time.Minute); !strings.Contains(out, read) {
		t.Errorf("turned on: %q", out)
	}

	// A failure shows in the findings until it works again, or is off.
	list := filepath.Join(l.st.Paths.Cache, scan.WatchFile)
	problems := func() int {
		n := 0
		for _, nv := range l.read().NotVerifiable {
			if nv.Check == findings.CheckChanges {
				n++
			}
		}
		return n
	}
	fails := func() {
		t.Helper()
		l.now = l.now.Add(4 * time.Minute)
		if code, out := l.try("run"); code != ExitError || !strings.Contains(out, "looking for changes") {
			t.Errorf("no permission: %d %q", code, out)
		}
	}
	if os.Getuid() != 0 {
		before := l.read().Summary.Counts.NotVerifiable
		os.Chmod(list, 0)
		fails()
		fails()
		if n := problems(); n != 1 || l.read().Summary.Counts.NotVerifiable != before+1 {
			t.Errorf("failed twice: said %d times", n)
		}
		os.Chmod(list, 0o600)
		after(4 * time.Minute)
		if problems() != 0 || l.read().Summary.Counts.NotVerifiable != before {
			t.Error("it works again and still says that it failed")
		}
		os.Chmod(list, 0)
		fails()
		l.run("config", "set", "schedule.watch", "false")
		after(4 * time.Minute)
		if problems() != 0 {
			t.Error("turned off and still says that it failed")
		}
		l.run("config", "set", "schedule.watch", "true")
		os.Chmod(list, 0o600)
	}
	os.WriteFile(fresh, content, 0o644)
	after(4 * time.Minute)

	// Another run at work: the changes wait for the next one.
	os.Remove(fresh)
	other := l.storeAt("one")
	if err := other.Lock(); err != nil {
		t.Fatal(err)
	}
	l.st.LockTimeout = 0
	if out := after(4 * time.Minute); out != "" {
		t.Errorf("busy: %q", out)
	}
	other.Unlock()
	if out := after(4 * time.Minute); !strings.Contains(out, read) {
		t.Errorf("after the other run: %q", out)
	}

	// Damaged, missing or of another configuration: a whole scan, but not
	// on every run.
	l.run("scan")
	os.WriteFile(list, []byte("x"), 0o600)
	if out := after(time.Minute); out != "" {
		t.Errorf("damaged, soon after a scan: %q", out)
	}
	if out := after(time.Hour); !strings.Contains(out, all) {
		t.Errorf("damaged: %q", out)
	}
	os.Remove(list)
	if out := after(time.Minute); strings.Contains(out, all) {
		t.Errorf("missing, soon after a scan: %q", out)
	}
	if out := after(time.Hour); !strings.Contains(out, all) {
		t.Errorf("missing: %q", out)
	}
	extra := filepath.Join(l.dir, "extra")
	os.MkdirAll(extra, 0o755)
	l.run("config", "add-folder", extra)
	if out := after(61 * time.Minute); !strings.Contains(out, all) {
		t.Errorf("another folder: %q", out)
	}
	if l.read().Scan.FinishedAt.Equal(scanned) {
		t.Error("no whole scan")
	}
}
