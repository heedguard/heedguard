package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/store"
)

// pathsLab is a home folder with a saved scan.
type pathsLab struct {
	t    *testing.T
	st   *store.Store
	env  inventory.Env
	cfg  contract.Config
	home string
	now  time.Time
}

func newPathsLab(t *testing.T) *pathsLab {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	return &pathsLab{t: t, st: newStore(t), env: inventory.Env{Home: home}, home: home, now: time.Now()}
}

func (l *pathsLab) at(rel string) string { return filepath.Join(l.home, rel) }

func (l *pathsLab) write(rel, body string) string {
	l.t.Helper()
	p := l.at(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		l.t.Fatal(err)
	}
	return p
}

func npmLock(version string) string {
	return fmt.Sprintf(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"left-pad":"*"}},"node_modules/left-pad":{"version":%q}}}`, version)
}

func (l *pathsLab) scan() {
	l.t.Helper()
	in := Collect(l.env, l.cfg, "mac", l.now)
	if err := in.CarryUnread(l.st.Paths.Cache); err != nil {
		l.t.Fatal(err)
	}
	if _, err := Evaluate(l.st, newDB(l.st), &in, Options{Run: "r", Now: l.now, Full: true}); err != nil {
		l.t.Fatal(err)
	}
	if err := Save(l.st.Paths.Cache, in); err != nil {
		l.t.Fatal(err)
	}
}

func (l *pathsLab) read(paths ...string) *PathsReport {
	l.t.Helper()
	rep, err := Paths(l.st, newDB(l.st), l.env, l.cfg, paths, func() time.Time { return l.now }, Options{Run: "p"})
	if err != nil {
		l.t.Fatal(err)
	}
	return rep
}

// input is the saved inventory; versions, those of a package by place.
func (l *pathsLab) input() *Input {
	l.t.Helper()
	in, err := Load(l.st.Paths.Cache)
	if err != nil || in == nil {
		l.t.Fatal("no saved inventory", err)
	}
	return in
}

func (l *pathsLab) versions(name string) map[string]string {
	out := map[string]string{}
	for _, p := range l.input().Packages {
		if p.Name == name {
			out[p.Path] = p.Version
		}
	}
	return out
}

// Only what a scan reads is read, whoever gives the path.
func TestPathsAreNotTrusted(t *testing.T) {
	l := newPathsLab(t)
	known := l.write("code/a/package-lock.json", npmLock("1.0.0"))
	l.cfg.ExcludedFolders = []string{l.at("code/private")}
	l.scan()

	outside, _ := filepath.EvalSymlinks(t.TempDir())
	os.WriteFile(filepath.Join(outside, "package-lock.json"), []byte(npmLock("6.6.6")), 0o644)
	os.Symlink(outside, l.at("code/link"))
	os.MkdirAll(l.at("code/b"), 0o755)
	os.Symlink(filepath.Join(outside, "package-lock.json"), l.at("code/b/package-lock.json"))
	os.MkdirAll(l.at("code/pipe"), 0o755)
	if err := syscall.Mkfifo(l.at("code/pipe/package-lock.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	l.write("code/env/pyvenv.cfg", "home = /usr/bin\n")
	bad := []string{
		"package-lock.json", // relative
		filepath.Join(outside, "package-lock.json"),
		l.at("code/link/package-lock.json"),
		l.at("code/b/package-lock.json"),
		l.at("code/pipe/package-lock.json"),
		l.write("code/private/package-lock.json", npmLock("6.6.6")),
		l.write("code/a/node_modules/x/package-lock.json", npmLock("6.6.6")),
		l.write("code/env/lib/package-lock.json", npmLock("6.6.6")),
		l.write(".cache/tool/package-lock.json", npmLock("6.6.6")),
		l.write("code/a/notes.txt", "x"),
	}
	rep := l.read(bad...)
	slices.Sort(bad)
	if !slices.Equal(rep.Ignored, bad) || rep.Report != nil || len(rep.Unread) != 0 {
		t.Errorf("ignored %q, unread %q", rep.Ignored, rep.Unread)
	}
	if got := l.versions("left-pad"); len(got) != 1 || got[known] != "1.0.0" {
		t.Errorf("%v", got)
	}
	// A link from outside into the tree leads to what is read there.
	in := filepath.Join(outside, "in")
	os.Symlink(l.at("code/a"), in)
	if rep := l.read(filepath.Join(in, "package-lock.json")); len(rep.Ignored) != 0 || rep.Report == nil {
		t.Errorf("through a link from outside: ignored %q", rep.Ignored)
	}
	// A bad one does not stop a good one.
	os.WriteFile(known, []byte(npmLock("1.0.1")), 0o644)
	if rep := l.read(bad[1], l.at("code/x/../a/package-lock.json")); len(rep.Ignored) != 1 || l.versions("left-pad")[known] != "1.0.1" {
		t.Errorf("ignored %q, %v", rep.Ignored, l.versions("left-pad"))
	}
}

// What cannot be read stays as it was, and is tried again.
func TestPathsUnread(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	l := newPathsLab(t)
	lock := l.write("code/a/package-lock.json", npmLock("1.0.0"))
	l.scan()
	os.WriteFile(lock, []byte(npmLock("2.0.0")), 0o644)
	for what, deny := range map[string]string{"file": lock, "folder": filepath.Dir(lock)} {
		os.Chmod(deny, 0)
		rep := l.read(lock)
		os.Chmod(deny, 0o755)
		if !slices.Equal(rep.Unread, []string{lock}) || l.versions("left-pad")[lock] != "1.0.0" {
			t.Errorf("%s: unread %q, %v", what, rep.Unread, l.versions("left-pad"))
		}
	}
	// The one beside it is read all the same.
	other := l.write("code/b/package-lock.json", npmLock("3.0.0"))
	os.WriteFile(lock, []byte("{"), 0o644)
	if rep := l.read(lock, other); !slices.Equal(rep.Unread, []string{lock}) || l.versions("left-pad")[lock] != "1.0.0" || l.versions("left-pad")[other] != "3.0.0" {
		t.Errorf("unread %q, %v", rep.Unread, l.versions("left-pad"))
	}
	os.WriteFile(lock, []byte(npmLock("2.0.0")), 0o644)
	if rep := l.read(lock); len(rep.Unread) != 0 || l.versions("left-pad")[lock] != "2.0.0" {
		t.Errorf("unread %q, %v", rep.Unread, l.versions("left-pad"))
	}
}

// A full scan does the same, and says which files they are.
func TestScanUnreadLockfile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	l := newPathsLab(t)
	denied := l.write("code/a/package-lock.json", npmLock("1.0.0"))
	broken := l.write("code/b/package-lock.json", npmLock("1.0.0"))
	fine := l.write("code/c/package-lock.json", npmLock("1.0.0"))
	l.scan()
	os.Chmod(denied, 0)
	os.WriteFile(broken, []byte(npmLock("2.0.0")[:60]), 0o644)
	os.WriteFile(fine, []byte(npmLock("2.0.0")), 0o644)
	for range 2 { // and the one after
		l.scan()
		in, got := l.input(), l.versions("left-pad")
		if !slices.Equal(in.Unread, []string{denied, broken}) || in.Carried != 2 {
			t.Errorf("unread %q, %d carried", in.Unread, in.Carried)
		}
		if got[denied] != "1.0.0" || got[broken] != "1.0.0" || got[fine] != "2.0.0" {
			t.Errorf("%v", got)
		}
		var said []string
		for _, n := range in.NotVerif {
			if n.Check == "lockfile" && n.Reason == "unreadable" {
				said = append(said, n.Detail)
			}
		}
		if !slices.Equal(said, in.Unread) {
			t.Errorf("not verifiable: %q", said)
		}
		if len(in.Errors) != 2 || !strings.Contains(in.Errors[0], denied) || !strings.Contains(in.Errors[1], broken) {
			t.Errorf("errors %q", in.Errors)
		}
	}
	// Read on its own later, it is no longer unread.
	os.WriteFile(broken, []byte(npmLock("2.0.0")), 0o644)
	l.read(broken)
	if in := l.input(); !slices.Equal(in.Unread, []string{denied}) || in.Carried != 1 || l.versions("left-pad")[broken] != "2.0.0" ||
		slices.ContainsFunc(in.NotVerif, func(n contract.NotVerifiable) bool { return n.Detail == broken }) {
		t.Errorf("unread %q, %d carried, %v", in.Unread, in.Carried, in.NotVerif)
	}
	os.Chmod(denied, 0o644)
	os.WriteFile(denied, []byte(npmLock("2.0.0")), 0o644)
	if l.scan(); len(l.input().Unread) != 0 || l.versions("left-pad")[denied] != "2.0.0" {
		t.Errorf("unread %q, %v", l.input().Unread, l.versions("left-pad"))
	}
}

// A watched folder may be a link: the paths below it are named as the walk
// names them. A plugin's lockfile is read though its folder is hidden.
func TestPathsThroughAWatchedLinkAndPlugins(t *testing.T) {
	l := newPathsLab(t)
	disk, _ := filepath.EvalSymlinks(t.TempDir())
	link := filepath.Join(filepath.Dir(disk), "link-"+filepath.Base(disk))
	if err := os.Symlink(disk, link); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(link)
	l.cfg.WatchedFolders = []contract.WatchedFolder{{Path: link}}
	real := filepath.Join(disk, "package-lock.json")
	os.WriteFile(real, []byte(npmLock("1.0.0")), 0o644)
	dir := l.at(".claude/plugins/cache/m/p/1.0.0")
	plugin := l.write(".claude/plugins/cache/m/p/1.0.0/package-lock.json", npmLock("1.0.0"))
	l.write(".claude/plugins/installed_plugins.json", `{"version":2,"plugins":{"p@m":[{"installPath":"`+dir+`"}]}}`)
	l.write(".claude/settings.json", `{"enabledPlugins":{"p@m":true}}`)
	l.scan()
	if got := l.versions("left-pad"); len(got) != 2 {
		t.Fatalf("scan: %v", got)
	}
	os.WriteFile(real, []byte(npmLock("2.0.0")), 0o644)
	os.WriteFile(plugin, []byte(npmLock("2.0.0")), 0o644)
	rep := l.read(filepath.Join(link, "package-lock.json"), plugin)
	if got := l.versions("left-pad"); len(got) != 2 || got[real] != "2.0.0" || got[plugin] != "2.0.0" {
		t.Errorf("%v, ignored %q, unread %q", got, rep.Ignored, rep.Unread)
	}
}

// A global folder reads again everything installed outside repos, as a scan
// does, with what pins each runtime; the lockfiles stay.
func TestPathsOfGlobalFolders(t *testing.T) {
	l := newPathsLab(t)
	l.env.VoltaHome, l.env.NVMDir = l.at(".volta"), l.at(".nvm")
	node := func(v string) { os.MkdirAll(l.at(".volta/tools/image/node/"+v+"/bin"), 0o755) }
	global := func(name, version string) string {
		return l.write(".nvm/versions/node/v24.3.0/lib/node_modules/"+name+"/package.json", `{"name":"`+name+`","version":"`+version+`"}`)
	}
	lock := l.write("code/a/package-lock.json", npmLock("1.0.0"))
	l.write("code/a/package.json", `{"name":"a","volta":{"node":"22.1.0"}}`)
	node("20.1.0")
	global("one", "1.0.0")
	l.scan()

	node("22.1.0")
	global("one", "1.1.0")
	added := global("two", "1.0.0")
	os.WriteFile(lock, []byte(npmLock("2.0.0")), 0o644) // not asked for
	rep := l.read(filepath.Dir(filepath.Dir(added)))
	if len(rep.Ignored)+len(rep.Unread) > 0 {
		t.Errorf("ignored %q, unread %q", rep.Ignored, rep.Unread)
	}
	got := l.input()
	want := Collect(l.env, l.cfg, "mac", l.now)
	key := func(ps []Package) []string {
		var out []string
		for _, p := range ps {
			if !fromLockfile(p.Source) {
				p.Since = ""
				out = append(out, fmt.Sprintf("%+v", p))
			}
		}
		slices.Sort(out)
		return out
	}
	if a, b := key(got.Packages), key(want.Packages); !slices.Equal(a, b) {
		t.Errorf("installed:\n%q\nwant\n%q", a, b)
	}
	pinned := slices.ContainsFunc(got.Packages, func(p Package) bool { return p.Version == "22.1.0" && len(p.PinnedBy) == 1 })
	if !pinned || l.versions("left-pad")[lock] != "1.0.0" {
		t.Errorf("pinned %v, %v", pinned, l.versions("left-pad"))
	}

	// The project moves to another release.
	manifest := l.write("code/a/package.json", `{"name":"a","volta":{"node":"20.1.0"}}`)
	l.read(manifest)
	for _, p := range l.input().Packages {
		if p.Manager == "volta" && p.Source == "runtime" && len(p.PinnedBy) != map[string]int{"20.1.0": 1, "22.1.0": 0}[p.Version] {
			t.Errorf("%s is pinned by %+v", p.Version, p.PinnedBy)
		}
	}
}

// What came and went between two scans is in the history, on its own days.
func TestPathsHistory(t *testing.T) {
	l := newPathsLab(t)
	l.write("code/a/package-lock.json", npmLock("1.0.0"))
	l.scan()
	day := func() string { return l.now.Local().Format(dayLayout) }
	l.now = l.now.AddDate(0, 0, 1)
	came := day()
	lock := l.write("code/b/package-lock.json", npmLock("6.6.6"))
	l.read(lock)
	l.now = l.now.AddDate(0, 0, 1)
	os.Remove(lock)
	l.read(lock)
	old, err := readHistory(l.st, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(old) != 1 || old[0].Version != "6.6.6" || old[0].Since != came || old[0].Until != came {
		t.Errorf("history %+v, want 6.6.6 on %s", old, came)
	}
}

// An inventory saved before what Paths needs was kept takes a full scan.
func TestPathsNeedsAWholeInput(t *testing.T) {
	l := newPathsLab(t)
	lock := l.write("code/a/package-lock.json", npmLock("1.0.0"))
	l.scan()
	in := l.input()
	in.Manifests = nil
	if err := Save(l.st.Paths.Cache, *in); err != nil {
		t.Fatal(err)
	}
	if _, err := Paths(l.st, newDB(l.st), l.env, l.cfg, []string{lock}, time.Now, Options{Run: "p"}); err != ErrNoInput {
		t.Errorf("%v", err)
	}
}
