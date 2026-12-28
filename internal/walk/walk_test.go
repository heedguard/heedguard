package walk

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

type tree struct {
	t    *testing.T
	root string
}

func (tr tree) file(rel, content string, age time.Duration) string {
	tr.t.Helper()
	p := filepath.Join(tr.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		tr.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		tr.t.Fatal(err)
	}
	mt := now.Add(-age)
	os.Chtimes(p, mt, mt)
	return p
}

func (tr tree) link(rel, target string) {
	tr.t.Helper()
	p := filepath.Join(tr.root, rel)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.Symlink(target, p); err != nil {
		tr.t.Fatal(err)
	}
}

const old = 200 * 24 * time.Hour

// build makes a tree with a main repo and two linked worktrees, an inactive
// repo, a submodule, excluded folders, link loops and hostile names.
func build(t *testing.T) (tree, Result) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	tr := tree{t, root}

	// app: main repo, last commit long ago; its worktree had a commit
	// yesterday, so the whole group is active.
	tr.file("app/.git/HEAD", "ref: refs/heads/main\n", old)
	tr.file("app/.git/logs/HEAD", "x\n", old)
	tr.file("app/.git/worktrees/feat/commondir", "../..\n", old)
	tr.file("app/.git/worktrees/feat/logs/HEAD", "x\n", 24*time.Hour)
	tr.file("app/package.json", "{}", old)
	tr.file("app/package-lock.json", "{}", old)
	tr.file("app/node_modules/dep/package.json", "{}", old)
	tr.file("app/node_modules/dep/package-lock.json", "{}", old)
	tr.file("wt/feat/.git", "gitdir: "+filepath.Join(root, "app/.git/worktrees/feat")+"\n", old)
	tr.file("wt/feat/package-lock.json", "{}", old)
	// A second worktree with a relative gitdir and no activity of its own.
	tr.file("app/.git/worktrees/fix/commondir", "../..\n", old)
	tr.file("wt/fix/.git", "gitdir: ../../app/.git/worktrees/fix\n", old)

	// legacy: nothing for a long time, except a lockfile is old too.
	tr.file("legacy/.git/logs/HEAD", "x\n", old)
	tr.file("legacy/requirements-dev.txt", "flask==1.0\n", old)
	tr.file("legacy/.venv/lib/site-packages/x/pyproject.toml", "", old)
	tr.file("legacy/env2/pyvenv.cfg", "home = /usr\n", old)
	tr.file("legacy/env2/lib/poetry.lock", "", old)

	// svc: no commit in 90 days but its go.sum changed last week. A
	// submodule inside it is a repo of its own, not a worktree.
	tr.file("svc/.git/logs/HEAD", "x\n", old)
	tr.file("svc/go.mod", "module svc\n", old)
	tr.file("svc/go.sum", "", 7*24*time.Hour)
	tr.file("svc/vendor/golang.org/x/net/go.mod", "", old)
	tr.file("svc/.git/modules/lib/HEAD", "x\n", old)
	tr.file("svc/lib/.git", "gitdir: ../.git/modules/lib\n", old)
	tr.file("svc/lib/uv.lock", "", old)

	// Links: a loop, a link out of the root and a linked lockfile.
	tr.link("app/loop", "..")
	tr.link("app/out", "/")
	tr.link("app/linked/package-lock.json", "/etc/hosts")

	// Hostile names: legal shell characters, and a newline.
	tr.file("weird/$(touch pwned)/package-lock.json", "{}", old)
	tr.file("weird/two\nlines/yarn.lock", "", old)

	// Folders excluded by the configuration, and skipped absolute folders.
	tr.file("big/data/package.json", "{}", old)
	tr.file("Library/Caches/x/package.json", "{}", old)

	res := Walk([]Root{{Path: root, Exclude: []string{"data"}}}, Options{Now: now, Skip: []string{filepath.Join(root, "Library")}})
	return tr, res
}

func rel(root, p string) string {
	if p == "" {
		return "-"
	}
	r, _ := filepath.Rel(root, p)
	return r
}

func TestCandidates(t *testing.T) {
	tr, res := build(t)
	var got []string
	for _, c := range res.Candidates {
		got = append(got, rel(tr.root, c.Path)+" "+c.Ecosystem+" "+c.Kind+" repo="+rel(tr.root, c.Repo))
	}
	want := []string{
		"app/package-lock.json npm lockfile repo=app",
		"app/package.json npm manifest repo=app",
		"legacy/requirements-dev.txt PyPI lockfile repo=legacy",
		"svc/go.mod Go manifest repo=svc",
		"svc/go.sum Go lockfile repo=svc",
		"svc/lib/uv.lock PyPI lockfile repo=svc/lib",
		"weird/$(touch pwned)/package-lock.json npm lockfile repo=-",
		"weird/two\nlines/yarn.lock npm lockfile repo=-",
		"wt/feat/package-lock.json npm lockfile repo=wt/feat",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("candidates:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range res.Candidates {
		hostile := strings.Contains(c.Path, "\n")
		if hostile != (c.PathIssue != "") {
			t.Errorf("%q: path issue %q", c.Path, c.PathIssue)
		}
	}
}

func TestRepos(t *testing.T) {
	tr, res := build(t)
	var got []string
	for _, r := range res.Repos {
		s := rel(tr.root, r.Root)
		if r.Worktree {
			s += " worktree of " + rel(tr.root, r.MainRepo)
		}
		if r.Active {
			s += " active"
		}
		got = append(got, s)
	}
	want := []string{
		"app active", // through its worktree
		"legacy",
		"svc active", // through go.sum
		"svc/lib",    // a submodule is not a worktree
		"wt/feat worktree of app active",
		"wt/fix worktree of app active",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("repos:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestNoErrorsAndLoopsAreNotFollowed(t *testing.T) {
	_, res := build(t)
	if len(res.Errors) > 0 {
		t.Fatalf("errors: %v", res.Errors)
	}
	if res.Dirs > 60 {
		t.Fatalf("%d folders: a link was followed", res.Dirs)
	}
}

func TestLimits(t *testing.T) {
	root := t.TempDir()
	deep := root
	for i := 0; i < 10; i++ {
		deep = filepath.Join(deep, "d")
	}
	os.MkdirAll(deep, 0o755)
	os.WriteFile(filepath.Join(deep, "go.mod"), nil, 0o644)
	res := Walk([]Root{{Path: root}}, Options{Now: now, MaxDepth: 5})
	if len(res.Candidates) != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "deeper than 5") {
		t.Fatalf("depth: %+v", res)
	}
	res = Walk([]Root{{Path: root}}, Options{Now: now, MaxDirs: 3})
	if len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "limit reached") {
		t.Fatalf("dirs: %v", res.Errors)
	}
}

func TestUnreadableFolderAndMissingRoot(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "locked"), 0o755)
	os.WriteFile(filepath.Join(root, "go.mod"), nil, 0o644)
	os.Chmod(filepath.Join(root, "locked"), 0)
	defer os.Chmod(filepath.Join(root, "locked"), 0o755)
	res := Walk([]Root{{Path: root}, {Path: filepath.Join(root, "missing")}, {Path: root}}, Options{Now: now})
	if len(res.Candidates) != 1 {
		t.Fatalf("candidates %+v (a root listed twice is walked once)", res.Candidates)
	}
	if len(res.Errors) != 2 {
		t.Fatalf("errors %v", res.Errors)
	}
	// Under home, a protected folder such as ~/Desktop is below the root:
	// a locked subfolder is denied too, so it is not verifiable.
	if len(res.Denied) != 1 || !strings.HasSuffix(res.Denied[0], "/locked") {
		t.Fatalf("denied %v", res.Denied)
	}
}

func TestBundlesAndHomeSkips(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	for _, d := range []string{"Library/x", ".npm/y", "go/pkg/mod/z", "go/src/w", "Pictures/Photos Library.photoslibrary/a", "Applications/A.app/Contents", "code/r"} {
		os.MkdirAll(filepath.Join(home, d), 0o755)
		os.WriteFile(filepath.Join(home, d, "go.mod"), nil, 0o644)
	}
	os.WriteFile(filepath.Join(home, ".zshrc"), nil, 0o644)
	skips := HomeSkips(home)
	want := []string{filepath.Join(home, ".npm"), filepath.Join(home, "Library"), filepath.Join(home, "go", "pkg")}
	if !slices.Equal(skips, want) {
		t.Fatalf("skips %v", skips)
	}
	res := Walk([]Root{{Path: home}}, Options{Now: now, Skip: skips})
	var got []string
	for _, c := range res.Candidates {
		rel, _ := filepath.Rel(home, c.Path)
		got = append(got, rel)
	}
	if !slices.Equal(got, []string{"code/r/go.mod", "go/src/w/go.mod"}) || len(res.Errors) != 0 {
		t.Fatalf("%v %v", got, res.Errors)
	}
}

// A watched folder that cannot be listed is reported as denied.
func TestDeniedRoot(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	locked := filepath.Join(root, "locked")
	os.MkdirAll(locked, 0o755)
	os.Chmod(locked, 0)
	defer os.Chmod(locked, 0o755)
	if os.Geteuid() == 0 {
		t.Skip("root lists any folder")
	}
	res := Walk([]Root{{Path: locked}, {Path: filepath.Join(root, "missing")}}, Options{Now: now})
	if len(res.Denied) != 1 || res.Denied[0] != locked {
		t.Fatalf("denied %v, errors %v", res.Denied, res.Errors)
	}
}

func TestCheckPath(t *testing.T) {
	for p, ok := range map[string]bool{
		"/Users/a/$(touch x)/`id`/'q'": true,
		"/Users/a/repo with spaces":    true,
		"/Users/a/ñandú":               true,
		"/Users/a/two\nlines":          false,
		"/Users/a/esc\x1b[31m":         false,
		"/Users/a/\xff":                false,
		"/Users/a/sep ":                false,
	} {
		if (CheckPath(p) == nil) != ok {
			t.Errorf("CheckPath(%q) = %v", p, CheckPath(p))
		}
	}
}

// Virtual environments are told, whatever their name, and never entered.
func TestPythonEnvs(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	for _, d := range []string{"a/.venv", "b/venv", "c/my-env"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
		os.WriteFile(filepath.Join(root, d, "pyvenv.cfg"), nil, 0o644)
		os.WriteFile(filepath.Join(root, d, "package.json"), nil, 0o644)
	}
	os.MkdirAll(filepath.Join(root, "d/venv"), 0o755) // not one
	r := Walk([]Root{{Path: root}}, Options{})
	want := []string{filepath.Join(root, "a/.venv"), filepath.Join(root, "b/venv"), filepath.Join(root, "c/my-env")}
	if !slices.Equal(r.PythonEnvs, want) || len(r.Candidates) != 0 {
		t.Errorf("%v %v", r.PythonEnvs, r.Candidates)
	}
}

// A walk limited to some files gives those that a whole walk would.
func TestWalkOnly(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	for _, p := range []string{"a/.git/HEAD", "a/package-lock.json", "a/sub/go.mod", "a/node_modules/x/package.json", "b/package-lock.json", "skip/package-lock.json"} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
		os.WriteFile(filepath.Join(root, p), nil, 0o644)
	}
	o := Options{Skip: []string{filepath.Join(root, "skip")}}
	whole := map[string]Candidate{}
	for _, c := range Walk([]Root{{Path: root}}, o).Candidates {
		whole[c.Path] = c
	}
	if len(whole) != 3 {
		t.Fatalf("%v", whole)
	}
	for _, p := range []string{"a/package-lock.json", "a/sub/go.mod", "a/node_modules/x/package.json", "b/package-lock.json", "skip/package-lock.json", "gone/go.mod"} {
		p = filepath.Join(root, p)
		o.Only = []string{p}
		got := Walk([]Root{{Path: root}}, o)
		want, ok := whole[p]
		if len(got.Candidates) != map[bool]int{true: 1}[ok] || ok && got.Candidates[0] != want {
			t.Errorf("%s: %+v, want %+v", p, got.Candidates, want)
		}
	}
	o.Only = []string{}
	if got := Walk([]Root{{Path: root}}, o); len(got.Candidates) != 0 {
		t.Errorf("nothing asked for: %+v", got.Candidates)
	}
}
