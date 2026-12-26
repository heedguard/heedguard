package scan

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/inventory"
)

// The packages of a disk that is not connected stay as last read; those of
// a repo deleted from a connected one, excluded or no longer watched do not.
func TestCarryUnread(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	home, disk, cache := filepath.Join(dir, "home"), filepath.Join(dir, "disk"), filepath.Join(dir, "cache")
	for _, d := range []string{home + "/h", disk + "/a/.git", disk + "/b"} {
		os.MkdirAll(d, 0o755)
	}
	lock := []byte(`{"lockfileVersion":3,"packages":{"":{},"node_modules/left-pad":{"version":"1.3.0"}}}`)
	for _, d := range []string{home + "/h", disk + "/a", disk + "/b"} {
		os.WriteFile(filepath.Join(d, "package-lock.json"), lock, 0o644)
	}
	watched := contract.Config{WatchedFolders: []contract.WatchedFolder{{Path: disk}}}
	scan := func(cfg contract.Config) (Input, []string) {
		t.Helper()
		in := Collect(inventory.Env{Home: home}, cfg, "test", time.Now())
		if err := in.CarryUnread(cache); err != nil {
			t.Fatal(err)
		}
		if err := Save(cache, in); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, p := range in.Packages {
			if p.Name == "left-pad" {
				rel, _ := filepath.Rel(dir, filepath.Dir(p.Path))
				got = append(got, rel)
			}
		}
		slices.Sort(got)
		return in, got
	}
	all := []string{"disk/a", "disk/b", "home/h"}
	in, got := scan(watched)
	if !slices.Equal(got, all) || in.Carried != 0 {
		t.Fatalf("connected: %v, carried %d", got, in.Carried)
	}
	read := in.PackagesRead()

	os.Rename(disk, disk+".off")
	for range 2 { // also from a scan that had carried them itself
		in, got = scan(watched)
		if !slices.Equal(got, all) || in.Carried != 2 || in.PackagesRead() != read-2 {
			t.Fatalf("disconnected: %v, carried %d, read %d", got, in.Carried, in.PackagesRead())
		}
		if len(in.Repos) != 1 || in.Repos[0].Root != filepath.Join(disk, "a") {
			t.Errorf("repos: %+v", in.Repos)
		}
		want := contract.NotVerifiable{Machine: Local, Check: "folder", Reason: "missing", Detail: disk}
		if !slices.ContainsFunc(in.NotVerif, func(n contract.NotVerifiable) bool {
			return n.Check == want.Check && n.Reason == want.Reason && n.Detail == want.Detail
		}) {
			t.Errorf("not verifiable: %+v", in.NotVerif)
		}
	}
	excluded := watched
	excluded.ExcludedFolders = []string{filepath.Join(disk, "b")}
	if _, got = scan(excluded); !slices.Equal(got, []string{"disk/a", "home/h"}) {
		t.Errorf("excluded: %v", got)
	}

	os.Rename(disk+".off", disk)
	os.RemoveAll(filepath.Join(disk, "a"))
	if in, got = scan(watched); !slices.Equal(got, []string{"disk/b", "home/h"}) || in.Carried != 0 {
		t.Errorf("connected again: %v, carried %d", got, in.Carried)
	}
	os.Rename(disk, disk+".off")
	if _, got = scan(contract.Config{}); !slices.Equal(got, []string{"home/h"}) {
		t.Errorf("no longer watched: %v", got)
	}
}
