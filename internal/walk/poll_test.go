package walk

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func pollTree(t *testing.T) (tree, []Root) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	tr := tree{t, root}
	for _, r := range []string{"a", "b", "group/c", "group/d"} {
		tr.file(r+"/package-lock.json", "{}", old)
		tr.file(r+"/package.json", "{}", old)
		tr.file(r+"/src/main.js", "", old)
		tr.file(r+"/node_modules/dep/package.json", "{}", old)
	}
	return tr, []Root{{Path: root, Exclude: []string{"left-out"}}}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// After any change, Poll names what a whole walk would find different, and
// ends up knowing the same as that walk.
func TestPoll(t *testing.T) {
	cases := []struct {
		name   string
		change func(t *testing.T, tr tree, outside string)
		want   []string
	}{
		{"nothing", func(*testing.T, tree, string) {}, nil},
		{"written in place", func(t *testing.T, tr tree, _ string) { tr.file("a/package-lock.json", `{"x":1}`, 0) }, []string{"a/package-lock.json"}},
		{"replaced by a rename", func(t *testing.T, tr tree, _ string) {
			must(t, os.Rename(tr.file("a/tmp", `{"x":1}`, old), filepath.Join(tr.root, "a/package-lock.json")))
		}, []string{"a/package-lock.json"}},
		{"written with its old date", func(t *testing.T, tr tree, _ string) { tr.file("a/package-lock.json", "[]", old) }, []string{"a/package-lock.json"}},
		{"a new repo, nested", func(t *testing.T, tr tree, _ string) { tr.file("x/y/z/go.sum", "", old) }, []string{"x/y/z/go.sum"}},
		{"a folder brought from elsewhere", func(t *testing.T, tr tree, outside string) {
			must(t, os.Rename(filepath.Join(outside, "moved"), filepath.Join(tr.root, "group/moved")))
		}, []string{"group/moved/sub/yarn.lock"}},
		{"a folder renamed", func(t *testing.T, tr tree, _ string) {
			must(t, os.Rename(filepath.Join(tr.root, "a"), filepath.Join(tr.root, "a2")))
		}, []string{"a/package-lock.json", "a/package.json", "a2/package-lock.json", "a2/package.json"}},
		{"a folder replaced by another", func(t *testing.T, tr tree, outside string) {
			must(t, os.RemoveAll(filepath.Join(tr.root, "a")))
			must(t, os.Rename(filepath.Join(outside, "moved"), filepath.Join(tr.root, "a")))
		}, []string{"a/package-lock.json", "a/package.json", "a/sub/yarn.lock"}},
		{"replaced one level above", func(t *testing.T, tr tree, outside string) {
			must(t, os.RemoveAll(filepath.Join(tr.root, "group")))
			must(t, os.Rename(filepath.Join(outside, "group"), filepath.Join(tr.root, "group")))
		}, []string{"group/c/package-lock.json", "group/c/package.json", "group/d/package-lock.json", "group/d/package.json"}},
		{"deleted", func(t *testing.T, tr tree, _ string) {
			must(t, os.Remove(filepath.Join(tr.root, "a/package-lock.json")))
		}, []string{"a/package-lock.json"}},
		{"in what a walk leaves out", func(t *testing.T, tr tree, outside string) {
			tr.file("a/node_modules/other/package.json", "{}", 0)
			tr.file("left-out/package-lock.json", "{}", 0)
			tr.file("skipped/package-lock.json", "{}", 0)
			tr.link("linked", outside)
		}, nil},
		{"a lockfile turned into a link", func(t *testing.T, tr tree, outside string) {
			must(t, os.Remove(filepath.Join(tr.root, "a/package-lock.json")))
			tr.link("a/package-lock.json", filepath.Join(outside, "moved/sub/yarn.lock"))
		}, []string{"a/package-lock.json"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr, roots := pollTree(t)
			out, _ := filepath.EvalSymlinks(t.TempDir())
			outside := tree{t, out}
			outside.file("moved/sub/yarn.lock", "", old)
			outside.file("group/c/package-lock.json", "{}", old)
			o := Options{Now: now, Track: true, Skip: []string{filepath.Join(tr.root, "skipped")}}
			seen := Walk(roots, o).Seen
			time.Sleep(20 * time.Millisecond) // Linux's clock for files is coarse
			c.change(t, tr, out)

			next, changed, relisted := Poll(roots, o, seen)
			var got []string
			for _, p := range changed {
				rel, _ := filepath.Rel(tr.root, p)
				got = append(got, rel)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("got %v, want %v", got, c.want)
			}
			whole := Walk(roots, o).Seen
			if !maps.Equal(next.Files, whole.Files) || !maps.Equal(next.Dirs, whole.Dirs) {
				t.Errorf("it knows\n%v\na walk\n%v", next, whole)
			}
			if c.name == "nothing" && relisted != 0 {
				t.Errorf("%d folders listed with no change", relisted)
			}
			if _, again, n := Poll(roots, o, next); len(again) != 0 || n != 0 {
				t.Errorf("the second time: %v, %d listed", again, n)
			}
		})
	}
}

// A disk that is not connected, or a folder that cannot be listed, is not a
// change; what changed there meanwhile is found when it is back.
func TestPollOutOfReach(t *testing.T) {
	tr, _ := pollTree(t)
	disk := filepath.Join(tr.root, "group")
	roots := []Root{{Path: filepath.Join(tr.root, "a")}, {Path: disk}}
	o := Options{Now: now, Track: true}
	seen := Walk(roots, o).Seen

	away := filepath.Join(tr.root, "unplugged")
	must(t, os.Rename(disk, away))
	next, changed, _ := Poll(roots, o, seen)
	if len(changed) != 0 || !maps.Equal(next.Files, seen.Files) {
		t.Errorf("unplugged: %v", changed)
	}
	tr.file("unplugged/c/package-lock.json", "[]", 0)
	must(t, os.Rename(away, disk))
	next, changed, _ = Poll(roots, o, next)
	if want := []string{filepath.Join(disk, "c/package-lock.json")}; !slices.Equal(changed, want) {
		t.Errorf("back: %v", changed)
	}

	if os.Getuid() == 0 {
		t.Skip("root reads everything")
	}
	dir := filepath.Join(tr.root, "a")
	tr.file("a/go.sum", "", 0)
	must(t, os.Chmod(dir, 0))
	defer os.Chmod(dir, 0o755)
	next, changed, _ = Poll(roots, o, next)
	if len(changed) != 0 {
		t.Errorf("no permission: %v", changed)
	}
	must(t, os.Chmod(dir, 0o755))
	if _, changed, _ = Poll(roots, o, next); !slices.Equal(changed, []string{filepath.Join(dir, "go.sum")}) {
		t.Errorf("permission again: %v", changed)
	}
}
