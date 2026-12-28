package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/budget"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/store"
)

// The match after an update loads only the packages the changes can
// affect (scan.ScopeFor). It must write exactly what matching every
// package writes: the same findings, identities, decisions and log, after
// advisories that widen, narrow, withdraw, move and merge.
func TestScopedRematch(t *testing.T) {
	spec := budget.Spec{Repos: 8, NPMPerRepo: 150, PyPIRepos: 2, PyPIPerRepo: 20, Installed: 400, Names: 600,
		NPMAdv: 1500, PyPIAdv: 200, GoAdv: 50, CratesAdv: 20, GemAdv: 20}
	dir := t.TempDir()
	tree := filepath.Join(dir, "Developer")
	if err := budget.Tree(tree, spec); err != nil {
		t.Fatal(err)
	}
	src := budget.NewSource(spec)
	srv := httptest.NewServer(src)
	defer srv.Close()

	newStoreAt := func(root string) *store.Store {
		st, err := store.New(store.Paths{Data: filepath.Join(root, "d"), Config: filepath.Join(root, "d"), Cache: filepath.Join(root, "c")})
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	scoped, full := filepath.Join(dir, "scoped"), filepath.Join(dir, "full")
	cur := newStoreAt(scoped)
	now := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	oldStore, oldClock, oldUpd, oldEnv, oldFull := openStore, clock, newUpdater, inventoryEnv, fullRematch
	t.Cleanup(func() {
		openStore, clock, newUpdater, inventoryEnv, fullRematch = oldStore, oldClock, oldUpd, oldEnv, oldFull
	})
	openStore = func() (*store.Store, error) { return cur, nil }
	clock = func() time.Time { return now }
	newUpdater = func(cache string) *advisories.Updater {
		u := advisories.NewUpdater(cache)
		u.CVEListBase = "" // no list of every CVE
		budget.Point(u, srv.URL)
		u.Client = srv.Client()
		return u
	}
	home := filepath.Join(dir, "home")
	inventoryEnv = func() (inventory.Env, error) { return inventory.Env{Home: home}, nil }
	run := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if code := Run(args, &out, &errOut); code != ExitOK {
			t.Fatalf("heedguard %s: %d\n%s%s", strings.Join(args, " "), code, out.String(), errOut.String())
		}
		return out.String()
	}

	run("config", "add-folder", tree)
	run("update")
	run("scan")
	before, err := findings.Read(cur)
	if err != nil || before == nil || len(before.Findings) < 50 {
		t.Fatalf("too few findings to compare: %v", err)
	}
	run("mute", before.Findings[0].ID, "--reason", "test", "--until", "2027-01-31")

	copyDir(t, scoped, full)
	src.Rework(now.Add(-time.Minute), 60)
	now = now.Add(2 * time.Hour)

	out := run("update")
	if !strings.Contains(out, "Matched again") {
		t.Fatalf("the update did not match again:\n%s", out)
	}
	loaded := rematchLoaded
	after, err := findings.Read(cur)
	if err != nil {
		t.Fatal(err)
	}
	cur, fullRematch = newStoreAt(full), true
	run("update")
	if loaded >= rematchLoaded {
		t.Errorf("the scoped match loaded %d packages, the full one %d", loaded, rematchLoaded)
	}
	t.Logf("scoped match: %d of %d packages", loaded, rematchLoaded)

	// The changes must reach the findings, or the comparison proves little.
	states := map[string]int{}
	for _, f := range after.Findings {
		states[f.State]++
	}
	if states["withdrawn"] == 0 || states["muted"] == 0 || len(after.Findings) <= len(before.Findings) {
		t.Errorf("the reworked advisories changed too little: %v, %d findings before, %d after", states, len(before.Findings), len(after.Findings))
	}

	// The downloader stamps the real time, not the test clock: those
	// fields, and the update lines of the log, are left out.
	clean := func(b []byte) string {
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		if m, ok := v.(map[string]any); ok {
			delete(m, "last_update_at")
			delete(m, "advisories_asked_at")
			if a, ok := m["advisories"].(map[string]any); ok {
				delete(a, "updated_at")
			}
			if m["type"] == "update" {
				return ""
			}
		}
		out, _ := json.Marshal(v)
		return string(out)
	}
	for _, rel := range []string{"d/findings.json", "d/state.json", "d/decisions.json"} {
		a, errA := os.ReadFile(filepath.Join(scoped, rel))
		b, errB := os.ReadFile(filepath.Join(full, rel))
		if errA != nil || errB != nil {
			t.Fatalf("%s: %v, %v", rel, errA, errB)
		}
		if clean(a) != clean(b) {
			t.Errorf("%s differs between the scoped and the full match", rel)
		}
	}
	logs := func(root string) []string {
		var lines []string
		filepath.WalkDir(filepath.Join(root, "d"), func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.Contains(p, "activity") {
				c, _ := os.ReadFile(p)
				for _, l := range strings.Split(strings.TrimSpace(string(c)), "\n") {
					if l = clean([]byte(l)); l != "" {
						lines = append(lines, l)
					}
				}
			}
			return nil
		})
		return lines
	}
	if a, b := logs(scoped), logs(full); !slices.Equal(a, b) {
		t.Errorf("the activity log differs between the scoped and the full match:\n%s\n---\n%s", strings.Join(a, "\n"), strings.Join(b, "\n"))
	}
}

func copyDir(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		dst := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(dst, 0o700)
		}
		r, err := os.Open(p)
		if err != nil {
			return err
		}
		defer r.Close()
		w, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(w, r); err != nil {
			w.Close()
			return err
		}
		return w.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
}
