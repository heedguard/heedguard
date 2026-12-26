package scan

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/inventory"
)

// A watched folder that cannot be read is not verifiable, so that its
// lockfiles do not pass for none.
func TestDeniedFolderIsNotVerifiable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists any folder")
	}
	home, _ := filepath.EvalSymlinks(t.TempDir())
	locked := filepath.Join(home, "Documents", "repos")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(locked, 0)
	defer os.Chmod(locked, 0o755)
	cfg := contract.Config{WatchedFolders: []contract.WatchedFolder{{Path: locked}}}
	in := Collect(inventory.Env{Home: home}, cfg, "test", time.Now())
	want := contract.NotVerifiable{Machine: Local, Check: "folder", Reason: "not_permitted", Detail: locked}
	for _, nv := range in.NotVerif {
		if reflect.DeepEqual(nv, want) {
			return
		}
	}
	t.Fatalf("not verifiable %+v, want %+v", in.NotVerif, want)
}

// Without any configuration, a repo cloned in ~/Downloads is read; tool
// caches in hidden folders and excluded folders are not.
func TestHomeIsWalkedByDefault(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	for _, d := range []string{"Downloads/clone", ".npm/_cacache/pkg", "Developer/old", "Developer/keep"} {
		os.MkdirAll(filepath.Join(home, d), 0o755)
		os.WriteFile(filepath.Join(home, d, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.3.0"}}}`), 0o644)
	}
	cfg := contract.Config{ExcludedFolders: []string{filepath.Join(home, "Developer/old")}}
	roots, skip := Roots(home, cfg)
	if len(roots) != 1 || roots[0].Path != home || !slices.Contains(skip, filepath.Join(home, ".npm")) {
		t.Fatalf("roots %v skip %v", roots, skip)
	}
	in := Collect(inventory.Env{Home: home}, cfg, "test", time.Now())
	var got []string
	for _, p := range in.Packages {
		if p.Name == "left-pad" {
			rel, _ := filepath.Rel(home, p.Path)
			got = append(got, rel)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"Developer/keep/package-lock.json", "Downloads/clone/package-lock.json"}) {
		t.Fatalf("locations %v", got)
	}
}

// A watched folder inside home of a config.json not yet migrated is not
// walked twice.
func TestWatchedFolderInHomeIsNotARoot(t *testing.T) {
	cfg := contract.Config{WatchedFolders: []contract.WatchedFolder{{Path: "/Users/ana/code"}, {Path: "/Volumes/D/code"}}}
	roots, _ := Roots("/Users/ana", cfg)
	if len(roots) != 2 || roots[1].Path != "/Volumes/D/code" {
		t.Fatalf("%v", roots)
	}
}
