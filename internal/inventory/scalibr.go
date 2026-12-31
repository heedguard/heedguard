package inventory

// Collectors built on osv-scalibr's extractors: lockfiles
// of npm, PyPI and Go found by the engine's own walk (internal/walk),
// Python packages installed in the interpreters' site-packages, Go binaries
// and Homebrew formulae.
//
// Only extractor/filesystem.Run is used, with each extractor imported by
// itself: importing osv-scalibr's root package or plugin/list links every
// plugin (60 MB, 129 modules).

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gobinary"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/bunlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagelockjson"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/pnpmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/yarnlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pdmlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pipfilelock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/poetrylock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/uvlock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/wheelegg"
	"github.com/google/osv-scalibr/extractor/filesystem/language/ruby/gemfilelock"
	"github.com/google/osv-scalibr/extractor/filesystem/language/rust/cargolock"
	"github.com/google/osv-scalibr/extractor/filesystem/os/homebrew"
	scalibrfs "github.com/google/osv-scalibr/fs"
	scalibrlog "github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/stats"

	"github.com/heedguard/heedguard/internal/safeio"
	"github.com/heedguard/heedguard/internal/walk"
)

// osv-scalibr logs its progress to stderr; the engine reports through its
// own result and activity log instead.
func init() { scalibrlog.SetLogger(quietLogger{}) }

type quietLogger struct{}

func (quietLogger) Errorf(string, ...any) {}
func (quietLogger) Warnf(string, ...any)  {}
func (quietLogger) Infof(string, ...any)  {}
func (quietLogger) Debugf(string, ...any) {}
func (quietLogger) Error(...any)          {}
func (quietLogger) Warn(...any)           {}
func (quietLogger) Info(...any)           {}
func (quietLogger) Debug(...any)          {}

type newExtractor func(*cpb.PluginConfig) (filesystem.Extractor, error)

var (
	pypiNameRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,198}[A-Za-z0-9])?$`)
	pypiVerRe   = regexp.MustCompile(`^[0-9][0-9A-Za-z.+!_-]{0,127}$`)
	goModRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~/+-]{0,255}$`)
	goVersionRe = regexp.MustCompile(`^v?[0-9]+\.[0-9]+(\.[0-9]+)?([-+.][0-9A-Za-z.+-]{1,100})?$`)
	// crates.io: names of ASCII letters, digits, - and _ (at most 64);
	// versions are semver.
	crateNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	crateVerRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]{1,100})?(\+[0-9A-Za-z.-]{1,100})?$`)
	// RubyGems: Gem::Version segments; the platform suffix of
	// Gemfile.lock ("1.15.4-x86_64-darwin") is already cut by the
	// extractor.
	gemNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	gemVerRe  = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+){0,20}$`)
)

// lockfileKinds maps each lockfile name to the extractors that read it and
// the ecosystem of its packages.
type lockfileKind struct {
	eco, source string
	ext         newExtractor
}

func lockfileKindOf(name string) (lockfileKind, bool) {
	switch name {
	case "package-lock.json", "npm-shrinkwrap.json":
		return lockfileKind{"npm", "npm-lockfile", packagelockjson.New}, true
	case "pnpm-lock.yaml":
		return lockfileKind{"npm", "npm-lockfile", pnpmlock.New}, true
	case "yarn.lock":
		return lockfileKind{"npm", "npm-lockfile", yarnlock.New}, true
	case "bun.lock":
		return lockfileKind{"npm", "npm-lockfile", bunlock.New}, true
	case "poetry.lock":
		return lockfileKind{"PyPI", "pypi-lockfile", poetrylock.New}, true
	case "Pipfile.lock":
		return lockfileKind{"PyPI", "pypi-lockfile", pipfilelock.New}, true
	case "uv.lock":
		return lockfileKind{"PyPI", "pypi-lockfile", uvlock.New}, true
	case "pdm.lock":
		return lockfileKind{"PyPI", "pypi-lockfile", pdmlock.New}, true
	case "go.mod":
		return lockfileKind{"Go", "go-mod", gomod.New}, true
	case "Cargo.lock":
		return lockfileKind{"crates.io", "cargo-lockfile", cargolock.New}, true
	case "Gemfile.lock", "gems.locked":
		return lockfileKind{"RubyGems", "gem-lockfile", gemfilelock.New}, true
	}
	if strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") {
		return lockfileKind{"PyPI", "pypi-lockfile", requirements.New}, true
	}
	return lockfileKind{}, false
}

// Lockfiles reads the files the walk found. Manifests other than go.mod
// (package.json, pyproject.toml, Pipfile) declare ranges, not versions, and
// are left to the dependency scope.
type Lockfiles struct{ Files []walk.Candidate }

func (Lockfiles) Name() string { return "lockfiles" }

func (l Lockfiles) Collect(_ Env, r *Result) {
	groups := map[string][]string{} // source + extractor name -> paths
	kinds := map[string]lockfileKind{}
	for _, c := range l.Files {
		k, ok := lockfileKindOf(filepath.Base(c.Path))
		if !ok {
			continue
		}
		if !utf8.ValidString(c.Path) {
			r.reject(k.source, c.Path, "path is not valid UTF-8")
			continue
		}
		key := k.source + "/" + filepath.Base(c.Path)
		if strings.HasPrefix(filepath.Base(c.Path), "requirements") {
			key = k.source + "/requirements"
		}
		groups[key] = append(groups[key], c.Path)
		kinds[key] = k
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		k := kinds[key]
		reg := registries{}
		for _, p := range readLockfiles(r, groups[key], k.ext) {
			if (k.eco == "crates.io" || k.eco == "RubyGems") && !reg.has(filepath.Join("/", p.Location.PathOrEmpty()), p.Name, p.Version) {
				continue // the project's own crates and gems, or from git
			}
			r.add(k.eco, k.source, p, "/")
		}
	}
}

// readLockfiles runs an extractor over lockfiles of its kind. Those it got
// nothing from because of an error go to Unread. One read in part, such as a
// pnpm lockfile with an entry the extractor does not know, counts as read:
// otherwise what is fixed in it would never be seen.
func readLockfiles(r *Result, paths []string, newFn newExtractor) []*extractor.Package {
	ps, failed, err := extract("/", paths, newFn)
	if err != nil && len(paths) > 1 {
		// The whole run failed: one at a time, only the culprit is lost.
		ps, failed = nil, nil
		for _, p := range paths {
			one, bad, err := extract("/", []string{p}, newFn)
			if err != nil {
				one, bad = nil, []string{p}
			}
			ps, failed = append(ps, one...), append(failed, bad...)
		}
	} else if err != nil {
		failed = paths
	}
	if len(failed) == 0 {
		return ps
	}
	read := map[string]bool{}
	for _, p := range ps {
		read[filepath.Join("/", p.Location.PathOrEmpty())] = true
	}
	for _, p := range failed {
		p = filepath.Join("/", p)
		f, err := os.Open(p)
		if err == nil {
			f.Close()
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // deleted since the walk
		case err != nil:
			r.Errors = append(r.Errors, err.Error())
		case read[p]:
			r.Errors = append(r.Errors, p+": read only in part")
		default:
			// Without the parser's message, which can quote the file.
			r.Errors = append(r.Errors, p+": not a valid lockfile")
		}
		if !read[p] {
			r.Unread = append(r.Unread, p)
		}
	}
	return ps
}

// Installed reads what is installed outside repos: Homebrew formulae,
// Python packages in the interpreters' site-packages and Go binaries.
type Installed struct{}

func (Installed) Name() string { return "installed" }

func (Installed) Collect(env Env, r *Result) {
	for _, prefix := range env.BrewPrefixes {
		cellar := filepath.Join(prefix, "Cellar")
		if !isDir(cellar) {
			continue
		}
		r.Roots = append(r.Roots, Root{Source: "homebrew-formula", Path: cellar})
		// The extractor recognises receipts by a /Cellar/ in their path, so it
		// runs from the prefix with everything but Cellar skipped.
		// Only the install receipts are handed to the extractor: walking the
		// Cellar would visit every installed file (264,000 on a real Mac,
		// 6 s). The extractor recognises them by a /Cellar/ in the path.
		receipts, _ := filepath.Glob(filepath.Join(cellar, "*", "*", "INSTALL_RECEIPT.json"))
		if len(receipts) == 0 {
			continue
		}
		first := len(r.Packages)
		for _, p := range runExtractor(r, prefix, receipts, homebrew.New) {
			loc := p.Location.PathOrEmpty()
			if !filepath.IsAbs(loc) {
				loc = filepath.Join(prefix, loc)
			}
			if strings.HasPrefix(loc, cellar+string(filepath.Separator)) {
				r.addFormula(cellar, loc, p) // casks have their own collector
			}
		}
		markUnneeded(r.Packages[first:], env.Home, prefix, receipts)
	}
	for _, dir := range globDirs(env.SitePackages) {
		r.Roots = append(r.Roots, Root{Source: "pypi-installed", Path: dir})
		for _, p := range runExtractor(r, dir, nil, wheelegg.New) {
			r.add("PyPI", "pypi-installed", p, dir)
		}
	}
	for _, dir := range globDirs(env.GoBinDirs) {
		r.Roots = append(r.Roots, Root{Source: "go-binary", Path: dir})
		mains := map[string][2]string{}
		for _, p := range runExtractor(r, dir, nil, gobinary.New) {
			n := len(r.Packages)
			r.add("Go", "go-binary", p, dir)
			if len(r.Packages) == n {
				continue
			}
			pk := &r.Packages[n]
			m, ok := mains[pk.Location]
			if !ok {
				pkgPath, mod := goMain(pk.Location)
				m = [2]string{pkgPath, mod}
				mains[pk.Location] = m
			}
			if m[0] != "" && goModRe.MatchString(m[0]) {
				pk.Owner = m[0]
			}
			if m[1] != "" && pk.Name != "stdlib" {
				pk.Direct = boolp(pk.Name == m[1])
			}
		}
	}
}

func globDirs(patterns []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, pat := range patterns {
		ms, _ := filepath.Glob(pat)
		for _, m := range ms {
			if isDir(m) && !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out
}

// regularFS opens regular files and folders only: a requirements.txt can
// name any other file with "-r", such as a link to /dev/urandom.
type regularFS struct{ scalibrfs.FS }

func (r regularFS) Open(name string) (fs.File, error) {
	fi, err := r.FS.Stat(name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() && !fi.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: name, Err: safeio.ErrNotRegular}
	}
	return r.FS.Open(name)
}

// runExtractor is extract for what is not a lockfile: the errors are noted
// without telling the files apart.
func runExtractor(r *Result, root string, paths []string, newFn newExtractor) []*extractor.Package {
	ps, failed, err := extract(root, paths, newFn)
	if err != nil {
		r.Errors = append(r.Errors, fmt.Sprintf("%s: %v", root, err))
	}
	if n := len(failed); n > 0 {
		r.Errors = append(r.Errors, fmt.Sprintf("%s: %d files could not be read, such as %s", root, n, failed[0]))
	}
	return ps
}

// extract runs one extractor over root, or only over paths when given.
// failed are the files that gave an error, relative to root and sorted; err
// is of the whole run. A file that makes the extractor panic costs that run,
// not the scan.
func extract(root string, paths []string, newFn newExtractor) (ps []*extractor.Package, failed []string, err error) {
	defer func() {
		if e := recover(); e != nil {
			ps, failed, err = nil, nil, fmt.Errorf("the extractor failed: %v", e)
		}
	}()
	ex, err := newFn(&cpb.PluginConfig{})
	if err != nil {
		return nil, nil, err
	}
	cfg := &filesystem.Config{
		Extractors: []filesystem.Extractor{ex},
		ScanRoots:  []*scalibrfs.ScanRoot{{FS: regularFS{scalibrfs.DirFS(root)}, Path: root}},
		Stats:      stats.NoopCollector{},
		MaxInodes:  500_000,
	}
	if paths != nil {
		cfg.PathsToExtract, cfg.IgnoreSubDirs = paths, true
	}
	res, st, err := filesystem.Run(context.Background(), cfg)
	if err != nil {
		err = fmt.Errorf("%s: %w", ex.Name(), err)
	}
	for _, s := range st {
		if s.Status == nil {
			continue
		}
		for _, f := range s.Status.FileErrors {
			failed = append(failed, f.FilePath)
		}
		if err == nil && s.Status.Status == plugin.ScanStatusFailed && len(s.Status.FileErrors) == 0 {
			err = fmt.Errorf("%s: %s", s.Name, s.Status.FailureReason)
		}
	}
	sort.Strings(failed)
	return res.Packages, failed, err
}

// add validates one package found by an extractor and records it.
func (r *Result) add(eco, source string, p *extractor.Package, root string) {
	loc := p.Location.PathOrEmpty()
	if !filepath.IsAbs(loc) {
		loc = filepath.Join(root, loc)
	}
	name, version := p.Name, p.Version
	if source == "go-binary" && name == "go" {
		// gobinary names the toolchain a binary was built with "go"; OSV
		// files the standard library's advisories under "stdlib".
		name = "stdlib"
	}
	if m, ok := p.Metadata.(*requirements.Metadata); ok && (m.VersionComparator != "==" && m.VersionComparator != "===" || strings.HasSuffix(version, ".*")) {
		// "numpy>=1.0" comes out as numpy 1.0: a bound, not what is
		// installed. Only exact pins say which version is used, and
		// "numpy==1.*" is not one.
		if r.Unpinned == nil {
			r.Unpinned = map[string]bool{}
		}
		r.Unpinned[loc] = true
		r.reject(source, loc, fmt.Sprintf("no exact version for %q", name))
		return
	}
	var ok bool
	switch eco {
	case "npm":
		ok = npmNameRe.MatchString(name) && npmVersionRe.MatchString(version)
	case "PyPI":
		ok = pypiNameRe.MatchString(name) && pypiVerRe.MatchString(version)
	case "Go":
		ok = goModRe.MatchString(name) && goVersionRe.MatchString(version)
	case "crates.io":
		ok = crateNameRe.MatchString(name) && crateVerRe.MatchString(version)
	case "RubyGems":
		ok = gemNameRe.MatchString(name) && gemVerRe.MatchString(version)
	}
	if !ok && version == "" {
		r.reject(source, loc, fmt.Sprintf("no exact version for %q", name))
		return
	}
	if !ok {
		r.reject(source, loc, fmt.Sprintf("bad name or version %q %q", name, version))
		return
	}
	r.Packages = append(r.Packages, Package{Ecosystem: eco, Name: name, Version: version, Source: source, Location: loc})
}

// addFormula records a Homebrew formula with the tap and on-request flag of
// its install receipt.
func (r *Result) addFormula(cellar, loc string, p *extractor.Package) {
	if !utf8.ValidString(loc) {
		r.reject("homebrew-formula", loc, "path is not valid UTF-8")
		return
	}
	if !brewNameRe.MatchString(p.Name) || !brewVerRe.MatchString(p.Version) {
		r.reject("homebrew-formula", loc, fmt.Sprintf("bad name or version %q %q", p.Name, p.Version))
		return
	}
	pkg := Package{Ecosystem: "Homebrew", Name: p.Name, Version: p.Version, Source: "homebrew-formula", Location: loc}
	var rcpt struct {
		OnRequest bool `json:"installed_on_request"`
		Source    struct {
			Tap string `json:"tap"`
		} `json:"source"`
	}
	receipt := filepath.Join(cellar, p.Name, p.Version, "INSTALL_RECEIPT.json")
	if readJSON(receipt, &rcpt) == nil {
		pkg.Direct = boolp(rcpt.OnRequest)
		if tapRe.MatchString(rcpt.Source.Tap) {
			pkg.Tap = rcpt.Source.Tap
		}
	}
	pkg.Installed = formulaVersions(filepath.Join(cellar, p.Name))
	if len(pkg.Installed) > 1 {
		pkg.Kept = keptKeg(cellar, p.Name, p.Version)
	}
	r.Packages = append(r.Packages, pkg)
}

// outsideUsers are the formulas that things installed outside Homebrew run
// on, such as virtual environments, gems and npm's global packages: that no
// formula needs them says nothing.
var outsideUsers = regexp.MustCompile(`^(node|deno|bun|python|python-tk|pypy3?|ruby|go|php|perl|lua|openjdk|rust|rustup|erlang|elixir|volta|nvm|fnm|mise|asdf|pyenv|rbenv|uv|pipx)(@.*)?$`)

// markUnneeded marks the formulas of a prefix that no other formula or cask
// installed needs, by the dependencies each receipt records. A receipt that
// cannot be read may need any of them, and then none is marked. Neither is
// one that brew would not uninstall as it is (pinned, or in several
// versions), nor one with a service set up.
func markUnneeded(ps []Package, home, prefix string, receipts []string) {
	type dep struct {
		Name string `json:"full_name"`
	}
	needed := map[string]bool{}
	need := func(from string, deps []dep) {
		for _, d := range deps {
			if n := path.Base(d.Name); n != from {
				needed[n] = true
			}
		}
	}
	for _, f := range receipts {
		var rcpt struct {
			Deps *[]dep `json:"runtime_dependencies"`
		}
		if readJSON(f, &rcpt) != nil || rcpt.Deps == nil {
			return
		}
		need(filepath.Base(filepath.Dir(filepath.Dir(f))), *rcpt.Deps)
	}
	caskroom := filepath.Join(prefix, "Caskroom")
	casks, err := os.ReadDir(caskroom)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return
	}
	for _, c := range casks {
		if !c.IsDir() || strings.HasPrefix(c.Name(), ".") {
			continue
		}
		var rcpt struct {
			Deps *struct {
				Formula []dep `json:"formula"`
			} `json:"runtime_dependencies"`
		}
		if readJSON(filepath.Join(caskroom, c.Name(), ".metadata/INSTALL_RECEIPT.json"), &rcpt) != nil || rcpt.Deps == nil {
			return
		}
		need("", rcpt.Deps.Formula)
	}
	// A renamed formula keeps its old name as a link to the new one.
	kegs, err := os.ReadDir(filepath.Join(prefix, "Cellar"))
	if err != nil {
		return
	}
	for _, k := range kegs {
		if k.Type()&fs.ModeSymlink == 0 {
			continue
		}
		to, err := os.Readlink(filepath.Join(prefix, "Cellar", k.Name()))
		if err != nil {
			return
		}
		if a, b := k.Name(), filepath.Base(to); needed[a] || needed[b] {
			needed[a], needed[b] = true, true
		}
	}
	exists := func(p string) bool {
		_, err := os.Lstat(p)
		return !errors.Is(err, fs.ErrNotExist)
	}
	for i := range ps {
		p := &ps[i]
		service := "homebrew.mxcl." + p.Name + ".plist"
		p.Unneeded = !needed[p.Name] && len(p.Installed) == 1 && !outsideUsers.MatchString(p.Name) &&
			!exists(filepath.Join(prefix, "var/homebrew/pinned", p.Name)) &&
			!exists(filepath.Join(home, "Library/LaunchAgents", service)) && !exists(filepath.Join("/Library/LaunchDaemons", service))
	}
}

// formulaVersions are the versions of a formula in its Cellar folder: an
// upgrade can leave the old one beside the new. A folder without a receipt
// is an install that did not finish, and does not count.
func formulaVersions(dir string) []string {
	receipts, _ := filepath.Glob(filepath.Join(dir, "*", "INSTALL_RECEIPT.json"))
	var out []string
	for _, f := range receipts {
		if v := filepath.Base(filepath.Dir(f)); brewVerRe.MatchString(v) {
			out = append(out, v)
		}
	}
	return out
}

// keptKeg says whether `brew cleanup` skips an old version, which it does
// with a warning and no error: it is the linked one, the pinned one, or
// something left a .keepme file in it.
func keptKeg(cellar, name, version string) bool {
	keg := filepath.Join(cellar, name, version)
	if _, err := os.Lstat(filepath.Join(keg, ".keepme")); err == nil {
		return true
	}
	real, err := filepath.EvalSymlinks(keg)
	if err != nil {
		return true // not known: no command that may do nothing
	}
	for _, d := range []string{"linked", "pinned"} {
		to, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(cellar), "var/homebrew", d, name))
		if err == nil && to == real {
			return true
		}
	}
	return false
}

// registries remembers, per lockfile, which entries come from the public
// registry: crates.io in Cargo.lock, a GEM section in Gemfile.lock. The
// project's own crates and gems, and those from git or a local path, have
// no advisories under their name, and matching them would only find
// another package that shares it.
type registries map[string]map[string]bool

func (r registries) has(path, name, version string) bool {
	set, ok := r[path]
	if !ok {
		set = registryEntries(path)
		r[path] = set
	}
	return set[name+"@"+version]
}

const maxLockfile = 64 << 20

func registryEntries(path string) map[string]bool {
	set := map[string]bool{}
	b, err := safeio.ReadFile(path, maxLockfile)
	if err != nil {
		return set
	}
	if filepath.Base(path) == "Cargo.lock" {
		var lock struct {
			Package []struct{ Name, Version, Source string } `toml:"package"`
		}
		if _, err := toml.Decode(string(b), &lock); err != nil {
			return set
		}
		for _, p := range lock.Package {
			if p.Source == "registry+https://github.com/rust-lang/crates.io-index" || p.Source == "sparse+https://index.crates.io/" {
				set[p.Name+"@"+p.Version] = true
			}
		}
		return set
	}
	for name, version := range GemSpecs(b, "GEM") {
		for _, v := range version {
			set[name+"@"+v] = true
		}
	}
	return set
}

var gemSpecRe = regexp.MustCompile(`^    ([^ (]+) \(([^-) ]+)(?:-[^)]*)?\)$`)

// GemSpecs returns the gems listed under the sections of Gemfile.lock
// with the given name ("GEM", "GIT", "PATH"), with their versions, the
// platform cut as osv-scalibr cuts it.
func GemSpecs(b []byte, section string) map[string][]string {
	out := map[string][]string{}
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if line != "" && line[0] != ' ' {
			in = line == section
			continue
		}
		if !in {
			continue
		}
		if m := gemSpecRe.FindStringSubmatch(line); m != nil && !slices.Contains(out[m[1]], m[2]) {
			out[m[1]] = append(out[m[1]], m[2])
		}
	}
	return out
}
