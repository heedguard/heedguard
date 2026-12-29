package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/schedule"
)

// A package that a malware advisory names is found, and the app told to
// notify it, within five minutes of its install: in a lockfile and in a
// global folder, with the Mac idle, during a scan and after it sleeps. The
// clock is the test's and the agent's runs are where launchd puts them.
func TestMarkedPackageIsNotifiedInTime(t *testing.T) {
	const (
		limit = 5 * time.Minute
		every = 4 * time.Minute // StartInterval of the app's agent
	)
	l := newLab(t)
	oldPower, oldAgent, oldNotify, lab := readPower, newAgent, appNotify, newUpdater
	t.Cleanup(func() { readPower, newAgent, appNotify = oldPower, oldAgent, oldNotify })
	readPower = func() schedule.Power { return schedule.Power{Known: true, Percent: 100} }
	newAgent = func() (*schedule.Agent, error) {
		return &schedule.Agent{Home: l.dir, Launchctl: func(...string) ([]byte, error) { return nil, nil }}, nil
	}
	newUpdater = func(cache string) *advisories.Updater {
		u := lab(cache)
		u.Now = func() time.Time { return l.now }
		return u
	}
	nvm := filepath.Join(l.dir, "home", ".nvm")
	inventoryEnv = func() (inventory.Env, error) {
		return inventory.Env{Home: filepath.Join(l.dir, "home"), NVMDir: nvm}, nil
	}
	// What the app would notify when it is called: the places of the open
	// urgents that move the icon.
	notified := map[string]time.Time{}
	appNotify = func(args ...string) error {
		if !slices.Equal(args, []string{"--notify"}) {
			t.Errorf("the app was called with %q", args)
		}
		doc, err := findings.Read(l.st)
		if err != nil || doc == nil {
			return err // nothing scanned yet
		}
		for _, f := range doc.Findings {
			if f.State != "open" || f.Level != "urgent" || !f.CountsForIcon {
				continue
			}
			for _, loc := range f.Locations {
				k := f.Package + " " + loc.Path
				if _, ok := notified[k]; !ok {
					notified[k] = l.now
				}
			}
		}
		return nil
	}
	write := func(path, content string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	lockfile := func(pkg string) string {
		dir := filepath.Join(l.tree, pkg)
		os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
		return write(filepath.Join(dir, "package-lock.json"), `{"name":"x","lockfileVersion":3,"packages":{"":{"dependencies":{"`+pkg+`":"*"}},
			"node_modules/`+pkg+`":{"version":"1.0.0"}}}`)
	}
	global := func(pkg string) string {
		return write(filepath.Join(nvm, "versions", "node", "v22.10.0", "lib", "node_modules", pkg, "package.json"),
			`{"name":"`+pkg+`","version":"1.0.0"}`)
	}
	agent := func(after time.Duration) {
		t.Helper()
		l.now = l.now.Add(after)
		if code, out := l.try("run"); code != ExitOK {
			t.Fatalf("run: %d\n%s", code, out)
		}
	}

	global("hg-harmless")
	l.run("config", "add-folder", l.tree)
	l.run("update")
	l.run("scan")
	agent(every)

	other := l.storeAt("one")
	l.st.LockTimeout = 0
	for i, c := range []struct {
		name string
		// wait goes from the install to the last run that may find it, and
		// returns what of that time the Mac was awake.
		wait func() time.Duration
	}{
		{"idle", func() time.Duration { agent(every); return every }},
		{"scan", func() time.Duration {
			// Another run is at work when the agent wakes up, and it had
			// already gone past the folder.
			if err := other.Lock(); err != nil {
				t.Fatal(err)
			}
			agent(20 * time.Second)
			other.Unlock()
			agent(every)
			return every + 20*time.Second
		}},
		{"sleep", func() time.Duration {
			// launchd runs what it missed as soon as the Mac wakes up.
			agent(9 * time.Hour)
			return 0
		}},
	} {
		inLock, inGlobal := "hg-lock-"+c.name, "hg-global-"+c.name
		l.src.Publish(fmt.Sprintf("MAL-2026-8000%d", 2*i), inLock, "1.0.0", l.now)
		l.src.Publish(fmt.Sprintf("MAL-2026-8000%d", 2*i+1), inGlobal, "1.0.0", l.now)
		// Published and downloaded before the install: how soon a new
		// advisory arrives is another test's.
		agent(61 * time.Minute)
		paths := map[string]string{inLock: lockfile(inLock), inGlobal: global(inGlobal)}
		if took := c.wait(); took >= limit {
			t.Errorf("%s: %s is past the limit", c.name, took)
		}
		for pkg, path := range paths {
			if _, ok := notified[pkg+" "+path]; !ok {
				t.Errorf("%s: %s is not notified", c.name, pkg)
			}
		}
	}
	for k := range notified {
		if strings.HasPrefix(k, "hg-harmless ") {
			t.Errorf("notified: %s", k)
		}
	}
}
