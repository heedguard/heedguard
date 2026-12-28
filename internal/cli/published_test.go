package cli

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/schedule"
	"github.com/heedguard/heedguard/internal/store"
)

// An update brings the date of a package read before it, says so, and asks for
// a registry's list only when there is something of it installed.
func TestUpdateDatesReleases(t *testing.T) {
	l := newLab(t)
	oldPower, lab := readPower, newUpdater
	t.Cleanup(func() { readPower = oldPower })
	battery := true
	readPower = func() schedule.Power { return schedule.Power{Known: true, Percent: 90, OnBattery: battery} }
	var mu sync.Mutex
	asked := map[string]int{}
	down := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Path]++
		mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		switch {
		case down:
			http.Error(w, "down", http.StatusBadGateway)
		case strings.Contains(string(b), "changelog_last_serial"):
			fmt.Fprint(w, `<methodResponse><params><param><value><int>7</int></value></param></params></methodResponse>`)
		case r.URL.Path == "/pypi":
			fmt.Fprintf(w, `<methodResponse><params><param><value><array><data><value><array><data><value><string>Hg.Example</string></value><value><string>1.2.3</string></value><value><int>%d</int></value><value><string>new release</string></value><value><int>8</int></value></data></array></value></data></array></value></param></params></methodResponse>`,
				l.now.Add(-time.Hour).Unix())
		}
	}))
	defer srv.Close()
	newUpdater = func(cache string) *advisories.Updater {
		u := lab(cache)
		u.Now = func() time.Time { return l.now }
		u.PyPIURL, u.GoIndexURL, u.RubyGemsURL = srv.URL+"/pypi", srv.URL+"/go", srv.URL+"/gems"
		return u
	}
	repo := filepath.Join(l.tree, "py")
	os.MkdirAll(filepath.Join(repo, ".git"), 0o755)
	os.WriteFile(filepath.Join(repo, "requirements.txt"), []byte("hg-example==1.2.3\n"), 0o644)
	os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/x\n\ngo 1.25\n\nrequire example.com/y v1.0.0\n"), 0o644)
	recent := func() (out []contract.Finding) {
		for _, f := range l.read().Findings {
			if f.Kind == "recent" {
				out = append(out, f)
			}
		}
		return out
	}
	l.run("config", "add-folder", l.tree)
	l.run("scan")
	l.run("update")
	if got := recent(); len(got) != 0 {
		t.Fatalf("dated before its list came: %+v", got)
	}
	l.now = l.now.Add(2 * time.Hour)
	l.run("update")
	got := recent()
	if len(got) != 1 || got[0].Ecosystem != "PyPI" || got[0].Package != "hg-example" || got[0].Level != "info" {
		t.Fatalf("after the update: %+v", got)
	}
	if asked["/pypi"] != 2 || asked["/go"] != 0 || asked["/gems"] != 0 {
		t.Errorf("on battery, with no gems: asked %v", asked)
	}

	// Without the lists the advisories are still up to date.
	down, battery = true, false
	l.now = l.now.Add(2 * time.Hour)
	l.run("update")
	var s contract.State
	if err := l.st.ReadJSON(store.StateFile, contract.KindState, &s); err != nil || s.LastUpdateAt == nil || !s.LastUpdateAt.Equal(l.now) {
		t.Errorf("last update %v, want %v (%v)", s.LastUpdateAt, l.now, err)
	}
	if len(recent()) != 1 {
		t.Errorf("a failed list took the finding away")
	}

	clear(asked)
	l.run("config", "set", "checks.recent_days", "0")
	l.run("update")
	if len(asked) != 0 {
		t.Errorf("off: asked %v", asked)
	}
}
