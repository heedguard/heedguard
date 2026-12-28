package cli

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/schedule"
	"github.com/heedguard/heedguard/internal/store"
)

type spy struct {
	next    http.RoundTripper
	asked   []string
	offline bool
}

func (s *spy) RoundTrip(r *http.Request) (*http.Response, error) {
	s.asked = append(s.asked, r.URL.Path)
	if s.offline {
		return nil, errors.New("no connection")
	}
	return s.next.RoundTrip(r)
}

// A package that comes in is matched with the advisories of now, not with
// those of the last update.
func TestRunFreshensAdvisories(t *testing.T) {
	l := newLab(t)
	oldPower, oldAgent, lab := readPower, newAgent, newUpdater
	t.Cleanup(func() { readPower, newAgent = oldPower, oldAgent })
	readPower = func() schedule.Power { return schedule.Power{Known: true, Percent: 100} }
	newAgent = func() (*schedule.Agent, error) {
		return &schedule.Agent{Home: l.dir, Launchctl: func(...string) ([]byte, error) { return nil, nil }}, nil
	}
	net := &spy{}
	newUpdater = func(cache string) *advisories.Updater {
		u := lab(cache)
		net.next = u.Client.Transport
		u.Client = &http.Client{Transport: net}
		u.Now = func() time.Time { return l.now }
		return u
	}
	install := func(repo, version string) {
		t.Helper()
		dir := filepath.Join(l.tree, repo)
		os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
		if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"name":"x","lockfileVersion":3,"packages":{"":{"dependencies":{"hg-example":"*"}},
			"node_modules/hg-example":{"version":"`+version+`"}}}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(d time.Duration) (int, string) {
		l.now, net.asked = l.now.Add(d), nil
		return l.try("run")
	}
	state := func() contract.State {
		var s contract.State
		if err := l.st.ReadJSON(store.StateFile, contract.KindState, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	urgent := func(id string) bool {
		return slices.ContainsFunc(l.read().Findings, func(f contract.Finding) bool {
			return f.Package == "hg-example" && f.State == "open" && f.Level == "urgent" && slices.Contains(f.Aliases, id)
		})
	}
	l.run("config", "add-folder", l.tree)
	l.run("update")
	l.run("scan")
	updated := *state().LastUpdateAt

	// Published after the update, and installed after that.
	l.now = l.now.Add(20 * time.Minute)
	l.src.Publish("MAL-2026-70001", "hg-example", "1.0.0", l.now)
	install("one", "1.0.0")
	code, out := run(4 * time.Minute)
	if code != ExitOK || !urgent("MAL-2026-70001") {
		t.Fatalf("not found: %d\n%s", code, out)
	}
	for _, p := range net.asked {
		// The record of an advisory that changed is fetched whether or not
		// what it names is installed.
		if !strings.HasPrefix(p, "/npm/") || strings.Contains(p, "hg-example") {
			t.Errorf("asked for %s", p)
		}
	}
	if !state().LastUpdateAt.Equal(updated) {
		t.Error("the rest of the sources count as updated")
	}

	// Many installs in a row: one download, once 15 minutes have passed, and
	// it has what was published meanwhile.
	l.src.Publish("MAL-2026-70002", "hg-example", "2.0.3", l.now.Add(2*time.Minute))
	for _, v := range []string{"2.0.1", "2.0.2", "2.0.3"} {
		install("one", v)
		if _, out := run(4 * time.Minute); len(net.asked) != 0 {
			t.Errorf("%s: asked for %v\n%s", v, net.asked, out)
		}
	}
	if run(4 * time.Minute); len(net.asked) == 0 || !urgent("MAL-2026-70002") {
		t.Errorf("after 16 minutes: asked for %v, found %v", net.asked, urgent("MAL-2026-70002"))
	}
	if run(20 * time.Minute); len(net.asked) != 0 {
		t.Errorf("nothing new: asked for %v", net.asked)
	}

	// The same version in another repo is not new.
	install("two", "2.0.3")
	if _, out := run(4 * time.Minute); len(net.asked) != 0 || !strings.Contains(out, "Read what changed") {
		t.Errorf("known version: asked for %v\n%s", net.asked, out)
	}

	// Without a connection it is matched with what there is.
	net.offline = true
	install("three", "1.0.0")
	run(4 * time.Minute)
	if len(net.asked) == 0 || !urgent("MAL-2026-70001") {
		t.Errorf("offline: asked for %v, found %v", net.asked, urgent("MAL-2026-70001"))
	}
	if run(16 * time.Minute); len(net.asked) != 0 {
		t.Errorf("offline: asked again: %v", net.asked)
	}
}
