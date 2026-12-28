// Package walk walks the watched folders and returns the lockfiles and
// manifests the inventory reads, and the git repos they belong to: which
// linked worktrees go with which repo, and which repos are active
// («Worktrees» and «Repos activos»).
//
// It is the engine's own walk: osv-scalibr's took 75% of a scan.
// It lists directories in parallel, never follows symbolic links and
// opens no file except a linked worktree's .git file and its commondir.
package walk

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// AlwaysExcluded are folder names never entered, whatever the configuration
// says: dependencies installed by package managers, git's own folder and
// Python virtual environments. A folder holding pyvenv.cfg is a virtual
// environment too, whatever its name.
var AlwaysExcluded = []string{"node_modules", ".git", "vendor", ".venv", "venv", ".tox", "__pycache__"}

// bundleSuffixes are folders macOS shows as one file: apps and media
// libraries. They hold no repos, and Photos' refuses to be listed.
var bundleSuffixes = []string{".app", ".photoslibrary", ".photolibrary", ".musiclibrary", ".tvlibrary",
	".aplibrary", ".fcpbundle", ".imovielibrary", ".logicx", ".band"}

func isBundle(name string) bool {
	for _, s := range bundleSuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}

// volumeSystem are the folders macOS keeps at the root of a volume: trash,
// Spotlight's index, document versions... They hold no repos and refuse to
// be listed. A list, not every hidden folder: outside home a repo may
// be in one.
var volumeSystem = map[string]bool{".Trashes": true, ".Spotlight-V100": true, ".fseventsd": true,
	".DocumentRevisions-V100": true, ".TemporaryItems": true}

// isVolumeSystem reports whether the folder name, in dir, is one of them.
func isVolumeSystem(dir, name string) bool {
	if dir != "/" && filepath.Dir(dir) != volumes {
		return false
	}
	return volumeSystem[name] || strings.HasPrefix(name, ".PKInstallSandboxManager")
}

// HomeSkips are the folders of home never walked:
// ~/Library (iCloud Drive and app data), Go's module cache, and every
// hidden folder directly in home, which hold tool caches (~/.npm, ~/.cargo,
// ~/.rustup…) whose manifests are dependencies, not the user's projects.
// Global packages, runtimes and extensions have their own collectors.
func HomeSkips(home string) []string {
	skips := []string{filepath.Join(home, "Library"), filepath.Join(home, "go", "pkg")}
	entries, _ := readDir(home)
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), ".") {
			skips = append(skips, filepath.Join(home, e.Name()))
		}
	}
	sort.Strings(skips)
	return skips
}

// ActiveWindow is how recent a commit or a lockfile change must be for a
// repo to be active.
const ActiveWindow = 90 * 24 * time.Hour

// candidates maps file names to their ecosystem and kind.
var candidates = map[string]struct{ eco, kind string }{
	"package-lock.json":   {"npm", "lockfile"},
	"npm-shrinkwrap.json": {"npm", "lockfile"},
	"yarn.lock":           {"npm", "lockfile"},
	"pnpm-lock.yaml":      {"npm", "lockfile"},
	"bun.lock":            {"npm", "lockfile"},
	"package.json":        {"npm", "manifest"},
	"poetry.lock":         {"PyPI", "lockfile"},
	"Pipfile.lock":        {"PyPI", "lockfile"},
	"uv.lock":             {"PyPI", "lockfile"},
	"pdm.lock":            {"PyPI", "lockfile"},
	"pyproject.toml":      {"PyPI", "manifest"},
	"Pipfile":             {"PyPI", "manifest"},
	"go.mod":              {"Go", "manifest"},
	"go.sum":              {"Go", "lockfile"},
	"Cargo.lock":          {"crates.io", "lockfile"},
	"Cargo.toml":          {"crates.io", "manifest"},
	"Gemfile.lock":        {"RubyGems", "lockfile"},
	"gems.locked":         {"RubyGems", "lockfile"},
	"Gemfile":             {"RubyGems", "manifest"},
	"gems.rb":             {"RubyGems", "manifest"},
	// Gradle: read only to count the projects without a lockfile, which
	// cannot be inventoried deterministically.
	"build.gradle":     {"Maven", "manifest"},
	"build.gradle.kts": {"Maven", "manifest"},
	"gradle.lockfile":  {"Maven", "lockfile"},
	// Deno: read only to count them.
	"deno.lock": {"Deno", "lockfile"},
}

// IsCandidate reports whether a file name is one the inventory reads, with
// its ecosystem and kind.
func IsCandidate(name string) (eco, kind string, ok bool) { return candidate(name) }

// candidate reports whether a file name is one the inventory reads.
// requirements.txt and its variants (requirements-dev.txt,
// requirements_test.txt) are PyPI lockfiles when they pin versions.
func candidate(name string) (eco, kind string, ok bool) {
	if c, ok := candidates[name]; ok {
		return c.eco, c.kind, true
	}
	if strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") {
		return "PyPI", "lockfile", true
	}
	return "", "", false
}

// Names are the fixed file names of an ecosystem's lockfiles and manifests,
// sorted.
func Names(eco string) []string {
	var out []string
	for name, c := range candidates {
		if c.eco == eco {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// DefaultWorkers is how many folders are listed at once. Measured on
// ~/Developer (131,000 folders, 16 cores, warm cache): 1 worker 4.1 s and
// 4.4 s of CPU; 4 workers 1.3 s and 5.6 s; 16 workers 1.9 s and 24 s, most
// of it in the kernel contending for the same locks.
const DefaultWorkers = 4

// Root is one watched folder.
type Root struct {
	Path    string
	Exclude []string // extra folder names to skip under this root
}

// Options limit the walk. Zero values take the defaults.
type Options struct {
	Now      time.Time
	Workers  int      // folders listed at once; 4 by default (see DefaultWorkers)
	MaxDepth int      // 40 by default
	MaxDirs  int      // 2,000,000 by default: past it the walk stops and says so
	Skip     []string // absolute folders never entered, such as ~/Library
	// Only limits the walk to these absolute paths, without symbolic links:
	// it lists just the folders on the way to them, by the same rules, so
	// that it returns those that a whole walk would.
	Only []string
	// Track keeps when every folder and candidate last changed, for Poll.
	Track bool
}

// Candidate is a lockfile or manifest found.
type Candidate struct {
	Path      string
	Ecosystem string // npm, PyPI, Go, crates.io, RubyGems, Maven, Deno
	Kind      string // lockfile, manifest
	Repo      string // root of the innermost repo holding it, or ""
	ModTime   time.Time
	// PathIssue is set when the path cannot be used in a command:
	// the location is still inventoried, but shown without one.
	PathIssue string
}

// Repo is a git repository found under a root.
type Repo struct {
	Root string
	// Worktree is true for a linked worktree, whose .git is a file;
	// MainRepo is then the root of the repo it belongs to, when known.
	Worktree bool
	MainRepo string
	// LastActivity is the newest of the last commit or checkout recorded
	// in the reflog and the change times of its lockfiles and package.json.
	LastActivity time.Time
	// Active is true when the repo or any worktree grouped with it had
	// activity within ActiveWindow.
	Active    bool
	PathIssue string
}

// Result is what one walk found. Every list is sorted by path.
type Result struct {
	Candidates []Candidate
	Repos      []Repo
	// PythonEnvs are the virtual environments seen, none of them entered.
	PythonEnvs []string
	Errors     []string // folders that could not be read, limits reached
	// Denied are the folders macOS did not let this process list (a
	// protected folder whose access the user denied). They are
	// in Errors too.
	Denied []string
	// CloudOnly are folders and lockfiles whose content is only in iCloud
	// ("dataless"): reading them would download them, so they are not read.
	CloudOnly []string
	// Unreadable are the folders that gave another error, such as a failing
	// disk. One deleted during the walk is not among them.
	Unreadable []string
	// Seen is what Poll compares with later; nil without Options.Track.
	Seen     *Seen
	Dirs     int
	Files    int
	Duration time.Duration
}

// Walk walks the roots.
func Walk(roots []Root, o Options) Result {
	start := time.Now()
	w := newWalker(o)
	seen := map[string]bool{}
	for _, r := range roots {
		abs, err := filepath.Abs(r.Path)
		if err == nil {
			// A watched folder the user chose may itself be a link; nothing
			// below it is followed.
			abs, err = filepath.EvalSymlinks(abs)
		}
		if err != nil {
			w.errorf("%s: %v", r.Path, err)
			continue
		}
		if seen[abs] {
			continue
		}
		seen[abs] = true
		w.wg.Add(1)
		go w.dir(abs, 0, "", r.excluded())
	}
	w.wg.Wait()
	return w.result(start)
}

// excluded are the folder names not entered under a root.
func (r Root) excluded() map[string]bool {
	excl := map[string]bool{}
	for _, n := range AlwaysExcluded {
		excl[n] = true
	}
	for _, n := range r.Exclude {
		excl[n] = true
	}
	return excl
}

func newWalker(o Options) *walker {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Workers <= 0 {
		o.Workers = min(DefaultWorkers, runtime.NumCPU())
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = 40
	}
	if o.MaxDirs <= 0 {
		o.MaxDirs = 2_000_000
	}
	w := &walker{o: o, sem: make(chan struct{}, o.Workers), repos: map[string]*Repo{}, skip: map[string]bool{}}
	for _, s := range o.Skip {
		w.skip[filepath.Clean(s)] = true
	}
	if o.Only != nil {
		w.only, w.through = map[string]bool{}, map[string]bool{}
		for _, p := range o.Only {
			p = filepath.Clean(p)
			w.only[p] = true
			for d := filepath.Dir(p); !w.through[d]; d = filepath.Dir(d) {
				w.through[d] = true
			}
		}
	}
	if o.Track {
		w.res.Seen = newSeen()
	}
	return w
}

type walker struct {
	o    Options
	sem  chan struct{}
	wg   sync.WaitGroup
	mu   sync.Mutex
	res  Result
	skip map[string]bool
	// only are the files asked for and through the folders above them; nil
	// for a whole walk.
	only, through map[string]bool
	// repos by root; filled as they are found
	repos   map[string]*Repo
	stopped bool
	// polling is true when the folders already in res.Seen look after
	// themselves, so that a listing enters only new ones.
	polling bool
}

func (w *walker) cloudOnly(path string) {
	w.mu.Lock()
	w.res.CloudOnly = append(w.res.CloudOnly, path)
	w.mu.Unlock()
}

func (w *walker) pythonEnv(path string) {
	w.mu.Lock()
	w.res.PythonEnvs = append(w.res.PythonEnvs, path)
	w.mu.Unlock()
}

func (w *walker) errorf(format string, a ...any) {
	w.mu.Lock()
	w.res.Errors = append(w.res.Errors, fmt.Sprintf(format, a...))
	w.mu.Unlock()
}

// dir lists one folder and walks its subfolders, in new goroutines while
// workers are free and inline otherwise.
func (w *walker) dir(path string, depth int, repo string, excl map[string]bool) {
	defer w.wg.Done()
	// Taken before listing it: a change meanwhile shows in the next Poll.
	var changed int64
	if w.res.Seen != nil {
		changed, _ = changeTime(path)
	}
	w.sem <- struct{}{}
	entries, err := readDir(path)
	<-w.sem
	if err != nil {
		w.errorf("%s: %v", quote(path), err)
		w.mu.Lock()
		switch {
		case errors.Is(err, fs.ErrPermission):
			w.res.Denied = append(w.res.Denied, path)
		case !errors.Is(err, fs.ErrNotExist):
			w.res.Unreadable = append(w.res.Unreadable, path)
		}
		w.mu.Unlock()
		return
	}

	w.mu.Lock()
	w.res.Dirs++
	if w.res.Dirs > w.o.MaxDirs {
		if !w.stopped {
			w.stopped = true
			w.res.Errors = append(w.res.Errors, fmt.Sprintf("stopped after %d folders: limit reached", w.o.MaxDirs))
		}
		w.mu.Unlock()
		return
	}
	if w.res.Seen != nil {
		w.res.Seen.Dirs[path] = changed
	}
	w.mu.Unlock()

	for _, e := range entries {
		if e.Name() == "pyvenv.cfg" && e.Type().IsRegular() {
			w.pythonEnv(path)
			return
		}
	}
	for _, e := range entries {
		if e.Name() == ".git" {
			if r := w.repo(path, e); r != nil {
				repo = path
			}
			break
		}
	}

	var subdirs []string
	var cands []Candidate
	var times []int64
	files := 0
	for _, e := range entries {
		name := e.Name()
		switch t := e.Type(); {
		case t&fs.ModeSymlink != 0:
			continue // never followed: links can loop or leave the root
		case t.IsDir():
			if excl[name] || isBundle(name) || isVolumeSystem(path, name) {
				if name == ".venv" || name == "venv" {
					if info, err := os.Lstat(filepath.Join(path, name, "pyvenv.cfg")); err == nil && info.Mode().IsRegular() {
						w.pythonEnv(filepath.Join(path, name))
					}
				}
				continue
			}
			sub := filepath.Join(path, name)
			if w.skip[sub] || w.only != nil && !w.through[sub] || w.polling && w.known(sub) {
				continue
			}
			if dataless(e) {
				w.cloudOnly(sub)
				continue
			}
			subdirs = append(subdirs, sub)
		case t.IsRegular():
			files++
			eco, kind, ok := candidate(name)
			if !ok {
				continue
			}
			p := filepath.Join(path, name)
			if w.only != nil && !w.only[p] {
				continue
			}
			c := Candidate{Path: p, Ecosystem: eco, Kind: kind, Repo: repo}
			info, err := e.Info()
			if err == nil {
				c.ModTime = info.ModTime()
				if datalessInfo(info) {
					w.cloudOnly(p)
					continue
				}
			}
			if err := CheckPath(p); err != nil {
				c.PathIssue = err.Error()
			}
			cands = append(cands, c)
			if w.res.Seen != nil {
				var t int64
				if info != nil {
					t = changeTimeOf(info)
				}
				times = append(times, t)
			}
		}
	}
	w.mu.Lock()
	for i, t := range times {
		w.res.Seen.Files[cands[i].Path] = t
	}
	w.res.Files += files
	w.res.Candidates = append(w.res.Candidates, cands...)
	w.mu.Unlock()

	if depth+1 > w.o.MaxDepth {
		if len(subdirs) > 0 {
			w.errorf("%s: deeper than %d folders, not entered", quote(path), w.o.MaxDepth)
		}
		return
	}
	for _, sub := range subdirs {
		w.wg.Add(1)
		select {
		case w.sem <- struct{}{}:
			<-w.sem
			go w.dir(sub, depth+1, repo, excl)
		default:
			w.dir(sub, depth+1, repo, excl)
		}
	}
}

// readDir lists a folder without sorting: the walk sorts its results once.
func readDir(path string) ([]fs.DirEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadDir(-1)
}

// repo records the repo whose root is path, given its .git entry.
func (w *walker) repo(path string, git fs.DirEntry) *Repo {
	r := &Repo{Root: path}
	if err := CheckPath(path); err != nil {
		r.PathIssue = err.Error()
	}
	gitdir := filepath.Join(path, ".git")
	switch t := git.Type(); {
	case t.IsDir():
	case t.IsRegular():
		// A linked worktree (or a submodule): ".git" holds "gitdir: <path>".
		dir, err := readGitFile(gitdir)
		if err != nil {
			w.errorf("%s: %v", quote(gitdir), err)
			return nil
		}
		gitdir = dir
		if common, err := readSmall(filepath.Join(dir, "commondir")); err == nil {
			// Only worktrees have commondir; it points to <main>/.git.
			c := strings.TrimSpace(string(common))
			if !filepath.IsAbs(c) {
				c = filepath.Join(dir, c)
			}
			r.Worktree = true
			if filepath.Base(filepath.Clean(c)) == ".git" {
				r.MainRepo = filepath.Dir(filepath.Clean(c))
			}
		}
	default:
		return nil
	}
	if info, err := os.Stat(filepath.Join(gitdir, "logs", "HEAD")); err == nil {
		r.LastActivity = info.ModTime()
	}
	w.mu.Lock()
	w.repos[path] = r
	w.mu.Unlock()
	return r
}

// readGitFile reads a .git file and returns the folder it points to.
func readGitFile(path string) (string, error) {
	b, err := readSmall(path)
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	dir, ok := strings.CutPrefix(strings.TrimSpace(line), "gitdir:")
	dir = strings.TrimSpace(dir)
	if !ok || dir == "" {
		return "", errors.New("not a gitdir file")
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(filepath.Dir(path), dir)
	}
	return filepath.Clean(dir), nil
}

// readSmall reads at most 4 KiB of a regular file, without following a link.
func readSmall(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|oNoFollow|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil, err
	}
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return nil, errors.New("binary content")
	}
	return b, nil
}

func (w *walker) result(start time.Time) Result {
	res := w.res
	// Lockfile and package.json changes count as activity of their repo.
	for _, c := range res.Candidates {
		if c.Repo == "" || (c.Kind != "lockfile" && !strings.HasSuffix(c.Path, "/package.json")) {
			continue
		}
		if r := w.repos[c.Repo]; r != nil && c.ModTime.After(r.LastActivity) {
			r.LastActivity = c.ModTime
		}
	}
	// A repo is active when it or any worktree grouped with it is.
	since := w.o.Now.Add(-ActiveWindow)
	group := func(r *Repo) string {
		if r.Worktree && r.MainRepo != "" {
			return r.MainRepo
		}
		return r.Root
	}
	active := map[string]bool{}
	for _, r := range w.repos {
		if r.LastActivity.After(since) {
			active[group(r)] = true
		}
	}
	for _, r := range w.repos {
		r.Active = active[group(r)]
		res.Repos = append(res.Repos, *r)
	}
	sort.Strings(res.PythonEnvs)
	sort.Slice(res.Candidates, func(i, j int) bool { return res.Candidates[i].Path < res.Candidates[j].Path })
	sort.Slice(res.Repos, func(i, j int) bool { return res.Repos[i].Root < res.Repos[j].Root })
	sort.Strings(res.Errors)
	sort.Strings(res.Denied)
	sort.Strings(res.CloudOnly)
	sort.Strings(res.Unreadable)
	res.Duration = time.Since(start)
	return res
}

// CheckPath refuses paths that cannot be shown or quoted safely in a command:
// not valid UTF-8, control characters (a newline would run
// what follows it when pasted), or longer than PATH_MAX. Characters such as
// $, backticks or quotes are legal and are handled by strict quoting.
func CheckPath(p string) error {
	if !utf8.ValidString(p) {
		return errors.New("path is not valid UTF-8")
	}
	if len(p) > 1024 {
		return errors.New("path longer than 1024 bytes")
	}
	for _, c := range p {
		if unicode.IsControl(c) || c == ' ' || c == ' ' {
			return fmt.Errorf("path has control character %U", c)
		}
	}
	return nil
}

// quote makes a path safe to put in an error message.
func quote(p string) string {
	if CheckPath(p) == nil {
		return p
	}
	return fmt.Sprintf("%q", p)
}
