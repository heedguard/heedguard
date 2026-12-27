package inventory

import (
	"bufio"
	"debug/buildinfo"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/extractor/filesystem/language/python/wheelegg"

	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/safeio"
)

// Global packages of pipx, uv tool, cargo install and the Rubies' gems.

var (
	pipxVenvRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$`)
	binNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
)

// Pipx reads the virtual environments of pipx: the package each was made
// for is direct, the rest are its dependencies.
type Pipx struct{}

func (Pipx) Name() string { return "pipx" }

func (Pipx) Collect(env Env, r *Result) {
	seen := map[string]bool{}
	for _, home := range env.PipxHomes {
		venvs, _ := filepath.Glob(filepath.Join(home, "venvs", "*"))
		sort.Strings(venvs)
		for _, v := range venvs {
			real, err := filepath.EvalSymlinks(v)
			if err != nil || seen[real] || !isDir(v) {
				continue
			}
			seen[real] = true
			name := filepath.Base(v)
			var meta struct {
				Main struct {
					Package string `json:"package"`
				} `json:"main_package"`
			}
			if err := readJSON(filepath.Join(v, "pipx_metadata.json"), &meta); err != nil {
				r.reject("pipx", v, "no readable pipx_metadata.json")
				continue
			}
			if !pipxVenvRe.MatchString(name) || !pypiNameRe.MatchString(meta.Main.Package) {
				r.reject("pipx", v, "bad environment or package name")
				continue
			}
			r.Roots = append(r.Roots, Root{Source: "pipx", Path: v})
			main := normalizePyPI(meta.Main.Package)
			r.addToolEnv("pipx", v, name, main)
		}
	}
}

// UVTools reads the virtual environments of uv tool: each folder has the
// name of the package it was made for, which is direct; the rest are its
// dependencies.
type UVTools struct{}

func (UVTools) Name() string { return "uv-tool" }

func (UVTools) Collect(env Env, r *Result) {
	if env.UVToolDir == "" {
		return
	}
	// As in pipx, the file its manager leaves in each environment.
	receipts, _ := filepath.Glob(filepath.Join(env.UVToolDir, "*", "uv-receipt.toml"))
	sort.Strings(receipts)
	for _, p := range receipts {
		v := filepath.Dir(p)
		name := filepath.Base(v)
		if !pypiNameRe.MatchString(name) {
			r.reject("uv-tool", v, "bad environment name")
			continue
		}
		r.Roots = append(r.Roots, Root{Source: "uv-tool", Path: v})
		r.addToolEnv("uv-tool", v, name, normalizePyPI(name))
	}
}

// addToolEnv records the packages of the environment a manager made for one
// tool, whose package is main.
func (r *Result) addToolEnv(source, env, owner, main string) {
	for _, dir := range globDirs([]string{filepath.Join(env, "lib", "python3*", "site-packages")}) {
		for _, p := range runExtractor(r, dir, nil, wheelegg.New) {
			n := len(r.Packages)
			r.add("PyPI", source, p, dir)
			if len(r.Packages) > n {
				pk := &r.Packages[n]
				pk.Owner, pk.Direct = owner, boolp(normalizePyPI(pk.Name) == main)
			}
		}
	}
}

var pypiSepRe = regexp.MustCompile(`[-_.]+`)

func normalizePyPI(s string) string { return strings.ToLower(pypiSepRe.ReplaceAllString(s, "-")) }

// CargoInstalls reads what cargo install put in CARGO_HOME, from its
// .crates2.json. Only crates from crates.io: one from git or a path has no
// advisories under its name.
type CargoInstalls struct{}

func (CargoInstalls) Name() string { return "cargo-install" }

func (CargoInstalls) Collect(env Env, r *Result) {
	if env.CargoHome == "" {
		return
	}
	path := filepath.Join(env.CargoHome, ".crates2.json")
	var doc struct {
		Installs map[string]struct {
			Bins []string `json:"bins"`
		} `json:"installs"`
	}
	if err := readJSON(path, &doc); err != nil {
		r.errorf(err)
		return
	}
	r.Roots = append(r.Roots, Root{Source: "cargo-install", Path: env.CargoHome})
	for key, in := range doc.Installs {
		// "name version (source)"
		f := strings.SplitN(key, " ", 3)
		if len(f) != 3 {
			r.reject("cargo-install", path, "bad install key")
			continue
		}
		src := strings.TrimSuffix(strings.TrimPrefix(f[2], "("), ")")
		if src != "registry+https://github.com/rust-lang/crates.io-index" && src != "sparse+https://index.crates.io/" {
			continue
		}
		if !crateNameRe.MatchString(f[0]) || !crateVerRe.MatchString(f[1]) {
			r.reject("cargo-install", path, "bad name or version")
			continue
		}
		pkg := Package{Ecosystem: "crates.io", Name: f[0], Version: f[1], Source: "cargo-install", Location: path, Direct: boolp(true)}
		bins := append([]string(nil), in.Bins...)
		sort.Strings(bins)
		if len(bins) > 0 && binNameRe.MatchString(bins[0]) {
			pkg.Owner = bins[0]
		}
		r.Packages = append(r.Packages, pkg)
	}
}

// Gems reads the gems of the Rubies installed by Homebrew and the version
// managers. For each Ruby, only the highest version of each gem counts: it
// is the one Ruby loads, and an older copy, a default gem included, stays
// on disk after an update. A project that pins an older one says so in its
// Gemfile.lock, which the repo scan reads. Apple's Ruby is not read here:
// gem cannot fix it (SystemGems).
type Gems struct{}

func (Gems) Name() string { return "gem-installed" }

// ruby is one Ruby with its gem folders.
type ruby struct {
	manager string
	bin     string   // its gem program, "" when unknown
	home    string   // where a gem update goes
	dirs    []string // folders with a specifications/ folder
}

func rubies(env Env) []ruby {
	var out []ruby
	claimed := map[string]bool{}
	gemDirs := func(root string) []string {
		ds, _ := filepath.Glob(filepath.Join(root, "lib", "ruby", "gems", "*"))
		var out []string
		for _, d := range ds {
			if isDir(filepath.Join(d, "specifications")) {
				out = append(out, d)
			}
		}
		return out
	}
	for _, mgr := range env.RubyRoots {
		roots, _ := filepath.Glob(mgr.Glob)
		sort.Strings(roots)
		for _, root := range roots {
			dirs := gemDirs(root)
			rb := ruby{manager: mgr.Manager, bin: filepath.Join(root, "bin", "gem")}
			if len(dirs) > 0 {
				rb.home = dirs[len(dirs)-1]
			}
			// chruby and rvm keep the gems a user installs apart.
			var own string
			switch mgr.Manager {
			case "chruby":
				own = filepath.Join(env.Home, ".gem", "ruby", strings.TrimPrefix(filepath.Base(root), "ruby-"))
			case "rvm":
				own = filepath.Join(filepath.Dir(filepath.Dir(root)), "gems", filepath.Base(root))
			}
			if own != "" && isDir(filepath.Join(own, "specifications")) {
				dirs, rb.home = append(dirs, own), own
			}
			if len(dirs) == 0 {
				continue
			}
			rb.dirs = dirs
			for _, d := range dirs {
				claimed[d] = true
			}
			out = append(out, rb)
		}
	}
	// Homebrew: the Cellar of each linked ruby formula, plus the shared
	// gem folder of its API version, where gem installs.
	seen := map[string]bool{}
	for _, prefix := range env.BrewPrefixes {
		opts, _ := filepath.Glob(filepath.Join(prefix, "opt", "ruby*"))
		sort.Strings(opts)
		for _, opt := range opts {
			f := filepath.Base(opt)
			if f != "ruby" && !strings.HasPrefix(f, "ruby@") {
				continue
			}
			real, err := ResolveWithin(prefix, opt)
			if err != nil || seen[real] {
				continue
			}
			seen[real] = true
			for _, d := range gemDirs(real) {
				rb := ruby{manager: "homebrew", bin: filepath.Join(opt, "bin", "gem"), home: d, dirs: []string{d}}
				shared := filepath.Join(prefix, "lib", "ruby", "gems", filepath.Base(d))
				if isDir(filepath.Join(shared, "specifications")) && !claimed[shared] {
					rb.dirs, rb.home = append(rb.dirs, shared), shared
					claimed[shared] = true
				}
				claimed[d] = true
				out = append(out, rb)
			}
		}
	}
	// gem install --user-install: ~/.gem/ruby/<API version>, used by the
	// Ruby of that API version.
	user, _ := filepath.Glob(filepath.Join(env.Home, ".gem", "ruby", "*"))
	sort.Strings(user)
	for _, d := range user {
		if claimed[d] || !isDir(filepath.Join(d, "specifications")) {
			continue
		}
		attached := false
		for i := range out {
			for _, od := range out[i].dirs {
				if filepath.Base(od) == filepath.Base(d) && strings.Contains(filepath.ToSlash(od), "/lib/ruby/gems/") {
					out[i].dirs = append(out[i].dirs, d)
					attached = true
					break
				}
			}
			if attached {
				break
			}
		}
		if !attached {
			out = append(out, ruby{manager: "user", home: d, dirs: []string{d}})
		}
	}
	return out
}

func (Gems) Collect(env Env, r *Result) {
	for _, rb := range rubies(env) {
		type best struct {
			version, path, dir string
			def                bool
		}
		top := map[string]best{}
		for _, d := range rb.dirs {
			r.Roots = append(r.Roots, Root{Source: "gem-installed", Path: d, Note: rb.manager})
			for _, sub := range []string{"specifications", filepath.Join("specifications", "default")} {
				specs, _ := filepath.Glob(filepath.Join(d, sub, "*.gemspec"))
				for _, s := range specs {
					name, version, ok := readGemspec(s)
					if !ok || !gemNameRe.MatchString(name) || !gemVerRe.MatchString(version) {
						r.reject("gem-installed", s, "bad or unreadable gemspec")
						continue
					}
					if b, ok := top[name]; ok {
						if c, err := match.Compare("RubyGems", version, b.version); err != nil || c <= 0 {
							continue
						}
					}
					top[name] = best{version, s, d, sub != "specifications"}
				}
			}
		}
		tool := ""
		if fi, err := os.Stat(rb.bin); err == nil && fi.Mode().IsRegular() {
			tool = rb.bin
		}
		for name, b := range top {
			owner := b.dir
			if b.def {
				owner = rb.home // default gems are part of Ruby: updates go to its home
			}
			r.Packages = append(r.Packages, Package{Ecosystem: "RubyGems", Name: name, Version: b.version, Source: "gem-installed",
				Location: b.path, Manager: rb.manager, Owner: owner, Tool: tool})
		}
	}
}

var (
	gemspecNameRe = regexp.MustCompile(`^\s*s\.name = "([^"]*)"(\.freeze)?\s*$`)
	gemspecVerRe  = regexp.MustCompile(`^\s*s\.version = "([^"]*)"(\.freeze)?\s*$`)
)

// readGemspec reads the name and version of an installed gemspec, which
// RubyGems writes in a fixed form. It is never evaluated.
func readGemspec(path string) (name, version string, ok bool) {
	f, err := safeio.Open(path)
	if err != nil {
		return "", "", false
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() && (name == "" || version == "") {
		if m := gemspecNameRe.FindStringSubmatch(sc.Text()); m != nil && name == "" {
			name = m[1]
		} else if m := gemspecVerRe.FindStringSubmatch(sc.Text()); m != nil && version == "" {
			version = m[1]
		}
	}
	return name, version, name != "" && version != ""
}

// SystemGems counts the gems of Apple's Ruby. They are not inventoried: gem
// cannot update them, and macOS does.
func SystemGems(env Env) int {
	n := 0
	seen := map[string]bool{}
	for _, pat := range env.SystemGemDirs {
		ds, _ := filepath.Glob(pat)
		for _, d := range ds {
			real, err := filepath.EvalSymlinks(d)
			if err != nil || seen[real] {
				continue
			}
			seen[real] = true
			specs, _ := filepath.Glob(filepath.Join(real, "specifications", "*.gemspec"))
			n += len(specs)
		}
	}
	return n
}

// goMain reads the package a Go binary was built from and its main
// module, for go install.
func goMain(path string) (pkg, mod string) {
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		return "", ""
	}
	return bi.Path, bi.Main.Path
}
