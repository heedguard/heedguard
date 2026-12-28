package scan

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/store"
)

func TestRecentReleases(t *testing.T) {
	st := newStore(t)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	pkg := func(name, path string, age time.Duration) Package {
		p := Package{Ecosystem: "npm", Name: name, Version: "1.0.0", Path: path, Source: "npm-lockfile"}
		if age != 0 {
			p.Published = now.Add(-age)
		}
		return p
	}
	in := Input{Machine: Local, Status: "ok", Packages: []Package{
		pkg("just-under", "/r/a/package-lock.json", 7*day-time.Second),
		pkg("just-under", "/r/b/package-lock.json", 7*day-time.Second),
		pkg("exactly", "/r/a/package-lock.json", 7*day),
		pkg("over", "/r/a/package-lock.json", 8*day),
		pkg("undated", "/r/a/package-lock.json", 0),
		pkg("ahead", "/r/a/package-lock.json", -time.Hour),
	}, Counts: map[string]int{"npm": 6}}
	eval := func(at time.Time) ([]contract.Finding, []contract.Finding) {
		t.Helper()
		if _, err := Evaluate(st, advisories.Open(st.Paths.Cache), &in, Options{Run: "r", Now: at, Full: true}); err != nil {
			t.Fatal(err)
		}
		doc, err := findings.Read(st)
		if err != nil {
			t.Fatal(err)
		}
		var recent []contract.Finding
		for _, f := range doc.Findings {
			if f.Kind == "recent" {
				recent = append(recent, f)
			}
		}
		return recent, doc.Findings
	}
	names := func(fs []contract.Finding) string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Package)
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	set := func(days string) {
		t.Helper()
		cfg := config.Default()
		if err := config.Set(&cfg, "checks.recent_days", days); err != nil {
			t.Fatal(err)
		}
		if err := st.Lock(); err != nil {
			t.Fatal(err)
		}
		defer st.Unlock()
		if err := st.WriteJSON(store.ConfigFile, cfg); err != nil {
			t.Fatal(err)
		}
	}

	got, _ := eval(now)
	if names(got) != "just-under" {
		t.Fatalf("7 days: %q", names(got))
	}
	f := got[0]
	if f.Level != "info" || f.CountsForIcon || len(f.Locations) != 2 || f.Published == nil || !f.Published.Equal(in.Packages[0].Published) {
		t.Errorf("finding: %+v", f)
	}
	if l := f.Locations[0]; l.Command != nil || !strings.HasPrefix(l.CommandUnavailable, "published on 2026-12-21") || !strings.HasSuffix(l.CommandUnavailable, "goes away on 2026-12-28") {
		t.Errorf("location: %+v", l)
	}

	set("10")
	if got, _ = eval(now); names(got) != "exactly just-under over" {
		t.Errorf("10 days: %q", names(got))
	}
	set("0")
	if got, all := eval(now); len(got) != 0 || len(all) != 0 {
		t.Errorf("off: %q, %d findings", names(got), len(all))
	}
	set("7")

	// It goes when the days pass: not resolved, and no identity stays.
	if again, _ := eval(now); len(again) != 1 || again[0].ID != f.ID {
		t.Errorf("another ID: %+v", again)
	}
	if got, all := eval(now.Add(2 * time.Second)); len(got) != 0 || len(all) != 0 {
		t.Errorf("after 7 days: %+v", all)
	}
	var state contract.State
	if err := st.ReadJSON(store.StateFile, contract.KindState, &state); err != nil {
		t.Fatal(err)
	}
	if len(state.Identities) != 0 {
		t.Errorf("identities left: %+v", state.Identities)
	}

	for _, bad := range []string{"-1", "31", "x"} {
		cfg := config.Default()
		if config.Set(&cfg, "checks.recent_days", bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A scan and a read of some paths take the dates from npm's cache; checking a
// finding again keeps the one known.
func TestRecentFromCache(t *testing.T) {
	st := newStore(t)
	home, _ := filepath.EvalSymlinks(t.TempDir())
	repo, now := filepath.Join(home, "code", "web"), time.Now()
	lock := filepath.Join(repo, "package-lock.json")
	cache := filepath.Join(home, ".npm/_cacache/index-v5/aa/bb/entry")
	for _, d := range []string{filepath.Join(repo, ".git"), filepath.Dir(cache)} {
		os.MkdirAll(d, 0o755)
	}
	install := func(version string) {
		t.Helper()
		if err := os.WriteFile(lock, []byte(`{"name":"web","lockfileVersion":3,"packages":{"":{"dependencies":{"hg-example":"*"}},"node_modules/hg-example":{"version":"`+version+`"}}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(cache, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		fmt.Fprintf(f, "\nhash\t{\"key\":\"make-fetch-happen:request-cache:https://registry.npmjs.org/hg-example/-/hg-example-%s.tgz\",\"metadata\":{\"resHeaders\":{\"last-modified\":%q}}}",
			version, now.Add(-48*time.Hour).UTC().Format(http.TimeFormat))
	}
	env, cfg := inventory.Env{Home: home}, config.Default()
	db := func() *advisories.DB { return advisories.Open(st.Paths.Cache) }
	clock := func() time.Time { return now }
	recent := func(step, version string) string {
		t.Helper()
		doc, err := findings.Read(st)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range doc.Findings {
			if f.Kind == "recent" && f.State == "open" && f.Locations[0].Version == version {
				return f.ID
			}
		}
		t.Fatalf("%s: %s is not there: %+v", step, version, doc.Findings)
		return ""
	}

	install("1.0.0")
	in := Collect(env, cfg, "mac", now)
	if _, err := Evaluate(st, db(), &in, Options{Run: "r", Now: now, Full: true}); err != nil {
		t.Fatal(err)
	}
	if err := Save(st.Paths.Cache, in); err != nil {
		t.Fatal(err)
	}
	id := recent("scan", "1.0.0")

	os.Rename(cache, cache+"-away")
	if _, _, err := Recheck(context.Background(), st, db(), env, cfg, []string{id}, clock, Options{Run: "r2"}); err != nil {
		t.Fatal(err)
	}
	if again := recent("recheck", "1.0.0"); again != id {
		t.Errorf("recheck: %s became %s", id, again)
	}
	os.Rename(cache+"-away", cache)

	install("1.1.0")
	if _, err := Paths(st, db(), env, cfg, []string{lock}, clock, Options{Run: "r3"}); err != nil {
		t.Fatal(err)
	}
	recent("paths", "1.1.0")
}
