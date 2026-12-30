// Package inventory collects what is installed on this Mac.
//
// This file holds the types every collector shares and the checks that keep
// untrusted names, versions and paths out of the inventory:
// anything that does not match the expected format is recorded under
// Rejected with the reason, never as a Package.
//
// The collectors here are our own: Homebrew casks, macOS apps, global npm
// packages and runtimes installed by version managers, which osv-scalibr does
// not cover on macOS. They use only the standard library, read
// files and never run anything.
package inventory

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/heedguard/heedguard/internal/safeio"
)

// Package is one installed thing.
type Package struct {
	Ecosystem string `json:"ecosystem"`         // Homebrew-cask, macOS-app, npm, runtime
	Name      string `json:"name"`              // cask token, bundle id, npm name, runtime name
	Version   string `json:"version"`           // as the source states it
	Source    string `json:"source"`            // collector that found it
	Location  string `json:"location"`          // absolute path it came from
	Direct    *bool  `json:"direct,omitempty"`  // installed on request / top-level global
	Manager   string `json:"manager,omitempty"` // volta, nvm, homebrew, uv, …
	Tap       string `json:"tap,omitempty"`     // Homebrew tap
	Title     string `json:"title,omitempty"`   // app display name
	Kind      string `json:"kind,omitempty"`    // app kind: mac, ios
	// Owner is what a fix acts on besides the package: the pipx or uv
	// tool environment, the binary of a crate, the gem folder, the package a Go
	// binary was built from; "app-store" for an app the App Store installed.
	Owner string `json:"owner,omitempty"`
	// BuildOnly marks an app without CFBundleShortVersionString: its
	// Version is the build number, which other versions do not compare to.
	BuildOnly bool   `json:"build_only,omitempty"`
	Tool      string `json:"tool,omitempty"` // the gem program of the Ruby the gem belongs to
	// Origin and OriginVersion are the source package a Linux binary
	// package was built from: Debian's and Ubuntu's advisories name it.
	Origin        string `json:"origin,omitempty"`
	OriginVersion string `json:"origin_version,omitempty"`
	// Installed are all the versions of a formula in the Cellar, and Kept
	// says that Homebrew does not clean this one up when it is old. Only
	// for the fix: they are not part of the inventory's document.
	Installed []string `json:"-"`
	Kept      bool     `json:"-"`
	// Unneeded: a formula that nothing else installed with Homebrew needs.
	Unneeded bool `json:"-"`
}

// Rejected is something a collector found but refused to report as a package.
type Rejected struct {
	Source   string `json:"source"`
	Location string `json:"location"`
	Reason   string `json:"reason"`
}

// Root is a place a collector looked at.
type Root struct {
	Source string `json:"source"`
	Path   string `json:"path"`
	Note   string `json:"note,omitempty"`
}

// Result gathers what the collectors produce.
type Result struct {
	Roots    []Root     `json:"roots"`
	Packages []Package  `json:"packages"`
	Rejected []Rejected `json:"rejected"`
	Errors   []string   `json:"errors,omitempty"`
	// Unread are the lockfiles nothing could be read from: without
	// permission, broken or still being written.
	Unread []string `json:"-"`
	// Unpinned are the requirements files with a package that has no exact
	// version, which cannot be matched.
	Unpinned map[string]bool `json:"-"`
	// Exposure is a server's; nil on the Mac or when the server's
	// listeners could not be read.
	Exposure *Exposure `json:"exposure,omitempty"`
	// Posture is a server's.
	Posture []Check `json:"posture,omitempty"`
	// Kernel is a server's running kernel, as uname -r gives it.
	Kernel string `json:"kernel,omitempty"`
}

// Env is everything a collector may take from the outside world, so tests
// can point it at a tree of example files.
type Env struct {
	Home         string   // user's home folder
	BrewPrefixes []string // Homebrew prefixes, e.g. /opt/homebrew
	AppDirs      []string // folders with .app bundles
	LinkRoots    []string // where a symlinked app may point, besides its app folder
	VoltaHome    string   // $VOLTA_HOME or ~/.volta
	NVMDir       string   // $NVM_DIR or ~/.nvm
	SitePackages []string // glob patterns of Python site-packages folders
	GoBinDirs    []string // glob patterns of folders with Go binaries
	PipxHomes    []string // $PIPX_HOME or its defaults
	UVToolDir    string   // $UV_TOOL_DIR or ~/.local/share/uv/tools
	PNPMHome     string   // $PNPM_HOME or ~/Library/pnpm
	CargoHome    string   // $CARGO_HOME or ~/.cargo
	GoInstallDir string   // where Go's installer puts Go: /usr/local/go
	// SystemVersion is macOS's SystemVersion.plist; empty to skip it.
	SystemVersion string
	// ClaudeManaged is the folder of Claude Code's managed settings; empty
	// to skip it.
	ClaudeManaged string
	// MacPosture reads this Mac's posture with Apple's tools.
	MacPosture bool
	RubyRoots  []RubyRoot
	// SystemGemDirs are glob patterns of Apple's Ruby gem folders.
	SystemGemDirs []string
}

// RubyRoot is a glob pattern of Ruby installs of a version manager.
type RubyRoot struct{ Manager, Glob string }

// DefaultEnv is the environment of the running user on macOS.
func DefaultEnv() (Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Env{}, err
	}
	return Env{
		Home:         home,
		BrewPrefixes: []string{"/opt/homebrew", "/usr/local"},
		AppDirs:      []string{"/Applications", filepath.Join(home, "Applications")},
		LinkRoots:    []string{"/System"},
		VoltaHome:    absEnvOr("VOLTA_HOME", filepath.Join(home, ".volta")),
		NVMDir:       absEnvOr("NVM_DIR", filepath.Join(home, ".nvm")),
		SitePackages: []string{
			"/opt/homebrew/lib/python3*/site-packages",
			"/usr/local/lib/python3*/site-packages",
			"/Library/Frameworks/Python.framework/Versions/*/lib/python3*/site-packages",
			filepath.Join(home, "Library/Python/*/lib/python/site-packages"),
			filepath.Join(home, ".local/share/uv/python/*/lib/python3*/site-packages"),
			filepath.Join(absEnvOr("PYENV_ROOT", filepath.Join(home, ".pyenv")), "versions/*/lib/python3*/site-packages"),
		},
		GoBinDirs:     []string{absEnvOr("GOBIN", filepath.Join(absEnvOr("GOPATH", filepath.Join(home, "go")), "bin"))},
		PipxHomes:     []string{absEnvOr("PIPX_HOME", filepath.Join(home, ".local/pipx")), filepath.Join(home, "Library/Application Support/pipx")},
		UVToolDir:     absEnvOr("UV_TOOL_DIR", filepath.Join(absEnvOr("XDG_DATA_HOME", filepath.Join(home, ".local/share")), "uv/tools")),
		PNPMHome:      absEnvOr("PNPM_HOME", filepath.Join(home, "Library/pnpm")),
		MacPosture:    true,
		CargoHome:     absEnvOr("CARGO_HOME", filepath.Join(home, ".cargo")),
		GoInstallDir:  "/usr/local/go",
		SystemVersion: "/System/Library/CoreServices/SystemVersion.plist",
		ClaudeManaged: "/Library/Application Support/ClaudeCode",
		RubyRoots: []RubyRoot{
			{"chruby", filepath.Join(home, ".rubies/*")},
			{"rbenv", filepath.Join(absEnvOr("RBENV_ROOT", filepath.Join(home, ".rbenv")), "versions/*")},
			{"rvm", filepath.Join(home, ".rvm/rubies/*")},
			{"asdf", filepath.Join(absEnvOr("ASDF_DATA_DIR", filepath.Join(home, ".asdf")), "installs/ruby/*")},
			{"mise", filepath.Join(home, ".local/share/mise/installs/ruby/*")},
		},
		SystemGemDirs: []string{"/Library/Ruby/Gems/*", "/System/Library/Frameworks/Ruby.framework/Versions/*/usr/lib/ruby/gems/*"},
	}, nil
}

// Collector is one source of packages.
type Collector interface {
	Name() string
	Collect(env Env, r *Result)
}

// Collectors returns our own collectors in a fixed order.
func Collectors() []Collector {
	return []Collector{System{}, Casks{}, Apps{}, NPMGlobal{}, Runtimes{}, Pipx{}, UVTools{}, CargoInstalls{}, Gems{}, EditorExtensions{}}
}

// Collect runs the given collectors and sorts the result so that two runs
// over the same files give the same document.
func Collect(env Env, cs []Collector) *Result {
	r := &Result{Roots: []Root{}, Packages: []Package{}, Rejected: []Rejected{}}
	for _, c := range cs {
		c.Collect(env, r)
	}
	sort.SliceStable(r.Packages, func(i, j int) bool {
		a, b := r.Packages[i], r.Packages[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Location < b.Location
	})
	return r
}

func (r *Result) reject(source, loc, reason string) {
	r.Rejected = append(r.Rejected, Rejected{Source: source, Location: strings.ToValidUTF8(loc, "�"), Reason: reason})
}

func (r *Result) errorf(err error) {
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		r.Errors = append(r.Errors, err.Error())
	}
}

// Conservative formats; anything else is rejected, not escaped.
var (
	brewNameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9@+._-]{0,99}$`)
	brewVerRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.,:_+-]{0,99}$`)
	tapRe        = regexp.MustCompile(`^[a-z0-9_-]+/[a-z0-9_-]+$`)
	npmNameRe    = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._~-]*/)?[A-Za-z0-9][A-Za-z0-9._~-]*$`)
	npmVersionRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,127}$`)
	bundleIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$`)
	appVerRe     = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_ ()-]{0,63}$`)
	runtimeVerRe = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){1,3}([.+-][0-9A-Za-z.]+)?$`)
)

// CheckPath returns why a path is unusable in a fix command, or "".
func CheckPath(p string) string {
	if !utf8.ValidString(p) {
		return "path is not valid UTF-8"
	}
	for _, c := range p {
		if unicode.IsControl(c) {
			return "path contains a control character"
		}
	}
	if strings.ContainsAny(p, "`$\\") {
		return "path contains shell metacharacters"
	}
	return ""
}

// ResolveWithin follows the symlinks in p and returns the real path only if
// it stays inside root (also resolved). Used for Homebrew links, which may
// point anywhere if the prefix was tampered with.
func ResolveWithin(root, p string) (string, error) {
	rr, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	rp, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(rr, rp)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("link leaves " + root)
	}
	return rp, nil
}

const maxJSON = 4 << 20

// readJSON decodes a small JSON file; larger files are refused.
func readJSON(path string, v any) error {
	b, err := safeio.ReadFile(path, maxJSON)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

func absEnvOr(k, def string) string {
	if v := os.Getenv(k); v != "" && filepath.IsAbs(v) {
		return v
	}
	return def
}

func boolp(b bool) *bool { return &b }
