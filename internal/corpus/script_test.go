package corpus

import (
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	engine "github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/store"
)

// A release published yesterday is a Warning when its package manager's files
// say that it has an install script, and Info when they do not.
func TestRecentWithInstallScript(t *testing.T) {
	cache, dir := corpusCache(t), t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "data"), Config: filepath.Join(dir, "data"), Cache: cache})
	if err != nil {
		t.Fatal(err)
	}
	root, _ := filepath.Abs(corpusDir)
	cfg := config.Default()
	cfg.WatchedFolders = []contract.WatchedFolder{{Path: filepath.Join(root, "npm")}}
	now := time.Now().UTC().Truncate(time.Second)
	in := engine.Collect(corpusEnv(t, root), cfg, "test", now)
	for i := range in.Packages {
		if p := &in.Packages[i]; strings.HasPrefix(p.Name, "hg-script-") {
			p.Published = now.Add(-24 * time.Hour)
		}
	}
	rep, err := engine.Evaluate(st, openDB(t, cache), &in, engine.Options{EngineVersion: "test", Run: "r", Now: now, Full: true})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range rep.Findings.Findings {
		if f.Kind == "recent" {
			got[strings.TrimPrefix(f.Package, "hg-script-")] = f.Level + " " + f.Locations[0].UnavailableReasons[0].Code
		}
	}
	const warning, info = "warning recent_script", "info recent"
	if want := map[string]string{"npm": warning, "pnpm": warning, "pnpm8": warning, "yarn": warning, "bun": warning,
		"none": info, "blocked": info}; !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
