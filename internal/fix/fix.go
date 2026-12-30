// Package fix decides how each location of a finding is fixed:
// the version that fixes it, whether that is a direct
// change, a lockfile to regenerate, a range someone else must widen, or no
// fix at all, and the command, built only from fixed templates with
// validated values. It also groups locations into sites with a common
// command.
//
// Nothing here runs anything: commands are text for the user to copy.
package fix

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/depscope"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/reason"
)

// Kinds of fix of a location (contract: fix_kind).
const (
	Direct     = "direct"     // change one dependency
	Regenerate = "regenerate" // the fixed version fits every declared range
	Range      = "range"      // a declared range must change: «depends on X»
	None       = "none"       // no fix published
	Unknown    = "unknown"    // the lockfile does not say enough
)

// Location is one place a vulnerable package is, as the inventory and the
// dependency scope saw it.
type Location struct {
	Ecosystem, Name, Version string
	// Path is the lockfile, manifest, receipt or package folder.
	Path string
	// Source is the inventory collector: npm-lockfile, pypi-lockfile,
	// go-mod, npm (global), homebrew-formula, pypi-installed, go-binary…
	Source  string
	Manager string // for global npm: volta, nvm, homebrew
	Tap     string // Homebrew tap
	// Owner is the pipx or uv tool environment, the binary of a crate, the gem
	// folder or the package a Go binary was built from; Tool, the gem
	// program of a gem's Ruby.
	Owner, Tool string
	// Format is the lockfile format from depscope ("npm v3", "pnpm v9",
	// "yarn v1", "bun", "poetry", "uv", "pdm", "Pipfile.lock",
	// "requirements", "go.mod"), "" for anything else.
	Format string
	Entry  depscope.Entry
	// PathIssue comes from the walk: the path cannot go in a command.
	PathIssue string
	// Machine is a server's alias, "" on this Mac. Binaries are the
	// server's packages to upgrade: those built from the source package
	// the advisory names, or the package itself.
	Machine  string
	Binaries []string
	// PinnedBy: of a runtime, what asks for its version.
	PinnedBy []contract.Pin
	// Default is the Volta runtime's default version, "" when unknown, and
	// Installed the versions Volta has. Of a formula, Installed are its
	// versions in the Cellar, and Kept says that Homebrew does not clean
	// this one up.
	Default   string
	Installed []string
	Kept      bool
}

// Plan is the fix of one location.
type Plan struct {
	Fixed     string // the version proposed, which fixes it; "" when none is published
	Kind      string
	DependsOn string // with Range: the direct dependency that must change
	Command   *contract.Command
	// Unavailable says why there is no command, when there is none.
	Unavailable string
	// Reason is Unavailable for the app to say in its language.
	Reason contract.Reason
	// PinnedBy goes to the location as it is.
	PinnedBy []contract.Pin
	// Unneeded goes to the location too: it is not part of the fix.
	Unneeded *contract.Unneeded
	sh       *shell // for merging into the site's command
	// install is the version a Volta runtime's command installs: Fixed, or
	// a later one that Volta already has.
	install string
}

// unavailable is a plan without a command, and why.
func unavailable(kind string, why reason.Reason) Plan {
	return Plan{Kind: kind, Unavailable: why.Text, Reason: why.Reason}
}

// Past is the plan of a malicious package that is no longer installed: there
// is nothing to change, only credentials to review. from and until are the
// days HeedGuard first and last saw it.
func Past(from, until string) Plan {
	return unavailable(None, reason.New("malicious_past", from, until))
}

// For decides the fix of a location for the records of one finding.
func For(recs []*advisories.Record, loc Location) Plan { return ForKnown(recs, nil, loc) }

// ForKnown is For with every known advisory of the package.
//
// The version is the lowest that fixes the finding, or a later one of the
// same line that fewer of the package's other known advisories affect: a
// lowest one still affected by others left the user with those findings, or
// with a new one. known is nil when there is nothing to look at.
func ForKnown(recs []*advisories.Record, known *match.Known, loc Location) Plan {
	if loc.Source == "editor-extension" {
		// A malicious or removed extension has no fixed version: it is
		// uninstalled.
		return uninstallExtension(loc)
	}
	if loc.Source != "mcp-server" && slices.ContainsFunc(recs, (*advisories.Record).Malicious) {
		// A malicious package has no fixed version: it is removed.
		return uninstallPackage(loc)
	}
	fixed, err := match.FixedVersion(recs, loc.Ecosystem, loc.Name, loc.Version)
	if (err != nil || fixed == "") && loc.Source != "mcp-server" && slices.ContainsFunc(recs, func(r *advisories.Record) bool {
		return match.Malicious(r, loc.Ecosystem, loc.Name, loc.Version)
	}) {
		// A release GitHub marks as malware, and no clean one above it: it
		// is removed too. With a clean one, moving to it also takes the
		// malware out.
		return uninstallPackage(loc)
	}
	if err != nil {
		return unavailable(Unknown, reason.New("fix_not_comparable", err.Error()))
	}
	if fixed == "" {
		if loc.Source == "mcp-server" {
			// Malicious, or with no fix: the server is removed.
			return unavailable(None, reason.New("mcp_remove", loc.Owner))
		}
		if by := advisories.PendingBy(loc.Ecosystem); by != "" {
			return unavailable(None, reason.New("distro_pending", by))
		}
		return unavailable(None, reason.New("no_fix"))
	}
	if loc.Source == "running-kernel" {
		// The fixed kernel comes with the server's other upgrades, and
		// counts once the server runs it.
		p := unavailable(Unknown, reason.New("running_kernel", fixed))
		p.Fixed = fixed
		return p
	}
	p := planAt(recs, loc, fixed)
	best := known.Best(recs, fixed, func(v string) bool { return sameLine(loc, fixed, v) })
	if best == fixed {
		return p
	}
	// The later one must not cost the command: it may not fit the ranges
	// that the lowest one fits.
	if q := planAt(recs, loc, best); q.Command != nil || p.Command == nil && q.Kind == p.Kind {
		return q
	}
	return p
}

// sameLine says whether moving from one fixed version to a later one stays
// in its release line, for a runtime, or in its major version.
func sameLine(loc Location, fixed, v string) bool {
	if loc.Source == "runtime" {
		return releaseLine(loc.Ecosystem, fixed) == releaseLine(loc.Ecosystem, v)
	}
	return !Major(loc.Ecosystem, fixed, v)
}

// NamesVersion says whether the commands of an ecosystem name the version
// they move to. Those of the servers' distributions, Homebrew and macOS go
// to the latest one.
func NamesVersion(eco string) bool {
	switch eco {
	case "Node", "CPython", "npm", "PyPI", "crates.io", "RubyGems", "Go":
		return true
	}
	return false
}

// planAt is the plan of a location that moves to one version.
func planAt(recs []*advisories.Record, loc Location, fixed string) Plan {
	p := Plan{Fixed: fixed}
	p.Kind, p.DependsOn = kindOf(loc, fixed)
	p.install = fixed
	if loc.Source == "runtime" && loc.Manager == "volta" {
		p.install = voltaVersion(recs, loc, fixed)
	}
	sh, cmd, why := command(loc, p)
	if cmd == nil && why.Text == "" {
		why = reason.New("no_command")
	}
	p.sh, p.Command, p.Unavailable, p.Reason = sh, cmd, why.Text, why.Reason
	// A default that also names the fixed version ("22") moves by itself.
	for _, pin := range loc.PinnedBy {
		if pin.Kind != contract.PinRuntimeDefault || !pin.AsksFor(fixed) {
			p.PinnedBy = append(p.PinnedBy, pin)
		}
	}
	if why := uncertain(loc, p); p.Command != nil && why.Text != "" {
		p.sh, p.Command, p.Unavailable, p.Reason = nil, nil, why.Text, why.Reason
	}
	return p
}

// voltaVersion is the version that replaces a Volta runtime. What
// `volta install` installs becomes the default, so the lowest fixed release
// could lower it: the default one is used if it has the fix, or else the
// highest of the line that Volta has and has it.
func voltaVersion(recs []*advisories.Record, loc Location, fixed string) string {
	good := func(v string) bool {
		if checkVersion(loc.Ecosystem, v) != nil || releaseLine(loc.Ecosystem, v) != releaseLine(loc.Ecosystem, fixed) {
			return false
		}
		c, err := match.Compare(loc.Ecosystem, v, fixed)
		if err != nil || c < 0 {
			return false
		}
		bad, err := match.AffectedBy(recs, loc.Ecosystem, loc.Name, v)
		return err == nil && !bad
	}
	if good(loc.Default) {
		return loc.Default
	}
	best := fixed
	for _, v := range loc.Installed {
		if c, err := match.Compare(loc.Ecosystem, v, best); err == nil && c > 0 && good(v) {
			best = v
		}
	}
	return best
}

// uncertain says why a command could end well without fixing anything, the
// goal to say instead: a command is given only when it fixes the
// finding or fails where the user sees it.
//
// npm 6 updates a transitive dependency only with node_modules installed,
// and without them changes nothing and says nothing.
//
// A new major version of a gem often asks for new ones of its
// dependencies, and those the Gemfile caps cannot move: bundle lock then
// ends well and leaves the lockfile as it was. It is a maybe: the
// lockfile does not have the dependencies of the fixed version, and asking
// for them would tell RubyGems what is installed.
func uncertain(loc Location, p Plan) reason.Reason {
	if npm6(loc.Format) && p.Kind == Regenerate {
		return reason.New("npm6_regenerate", loc.Name, p.Fixed)
	}
	if loc.Format != "bundler" || !Major(loc.Ecosystem, loc.Version, p.Fixed) {
		return reason.Reason{}
	}
	var pins []string
	for _, r := range loc.Entry.Pinned {
		if gemCapped(r.Range) && checkName(loc.Ecosystem, r.Name) == nil {
			pins = append(pins, r.Name+" ("+r.Range+")")
		}
	}
	if len(pins) == 0 {
		return reason.Reason{}
	}
	return reason.New("gemfile_limits", loc.Name, p.Fixed, strings.Join(pins, ", "))
}

// kindOf classifies the fix of a location that has a fixed version.
func kindOf(loc Location, fixed string) (string, string) {
	e := loc.Entry
	switch loc.Source {
	case "homebrew-formula":
		return Direct, ""
	case "npm-global":
		if strings.Count(filepath.ToSlash(loc.Path), "/node_modules/") > 1 {
			return Range, globalParent(loc.Path)
		}
		return Direct, ""
	case "pypi-installed":
		return Unknown, ""
	case "pipx", "uv-tool", "cargo-install", "gem-installed", "runtime", "macos", "macos-app", "mcp-server", "dpkg", "rpm", "apk":
		return Direct, ""
	case "go-binary":
		switch {
		case e.Relation == depscope.Direct:
			return Direct, ""
		case loc.Name == "stdlib" || e.Relation != depscope.Transitive:
			return Unknown, ""
		}
		return Range, loc.Owner // a new release of the tool must bring it
	}
	switch {
	case loc.Format == "cargo":
		// cargo update --precise moves any crate of the lockfile and
		// refuses, changing nothing, a version a manifest excludes.
		// Cargo.lock keeps no ranges, but Cargo's are compatible ones by
		// default: a semver-incompatible fix (0.5 → 1.0) needs whoever
		// asks for the crate to ask for it first.
		if cargoCompatible(loc.Version, fixed) {
			return Regenerate, ""
		}
		switch e.Relation {
		case depscope.Direct:
			return Range, "Cargo.toml"
		case depscope.Transitive:
			if v := firstVia(e); v != "" {
				return Range, v
			}
		}
		return Unknown, ""
	case loc.Format == "bundler" && e.Relation == depscope.Direct:
		// No command edits the Gemfile: its requirement must admit the fix.
		for _, r := range e.Declared {
			ok, err := Fits(loc.Ecosystem, r, fixed)
			if err != nil {
				return Unknown, ""
			}
			if !ok {
				return Range, "Gemfile"
			}
		}
		return Regenerate, ""
	case (loc.Format == "uv" || loc.Format == "poetry") && e.Relation == depscope.Direct && len(e.Declared) > 0:
		// What pyproject.toml declares admits the fix: the lockfile
		// moves and the declaration stays as it is.
		for _, r := range e.Declared {
			if ok, err := Fits(loc.Ecosystem, r, fixed); err != nil || !ok {
				return Direct, ""
			}
		}
		return Regenerate, ""
	case loc.Ecosystem == "Go":
		return Direct, "" // go get raises an indirect requirement too
	case loc.Format == "requirements":
		return Direct, "" // the file lists it: change its line
	case e.Relation == depscope.Direct:
		if who := requiredAgainst(loc, fixed); len(who) > 0 {
			return Range, who[0]
		}
		return Direct, ""
	case e.Relation != depscope.Transitive:
		return Unknown, ""
	case !e.RangesKnown:
		return Unknown, firstVia(e)
	}
	if len(e.Ranges) == 0 {
		return Unknown, firstVia(e)
	}
	for _, r := range e.Ranges {
		ok, err := Fits(loc.Ecosystem, r, fixed)
		if err != nil {
			return Unknown, firstVia(e)
		}
		if !ok {
			return Range, firstVia(e)
		}
	}
	return Regenerate, ""
}

// requiredAgainst names the installed packages that ask for a direct npm,
// pnpm, yarn or bun dependency with a range the fixed version does not fit:
// moving it alone fails (npm's ERESOLVE) or leaves them broken. A
// range that cannot be evaluated says nothing. What the fixed version asks
// for in turn is not in the lockfile, and asking the registry would send
// the inventory out.
func requiredAgainst(loc Location, fixed string) []string {
	if loc.Ecosystem != "npm" {
		return nil
	}
	var who []string
	for _, r := range loc.Entry.RequiredBy {
		if ok, err := Fits(loc.Ecosystem, r.Range, fixed); err == nil && !ok && !slices.Contains(who, r.Name) {
			who = append(who, r.Name)
		}
	}
	slices.Sort(who)
	return who
}

// cargoCompatible reports whether Cargo's default requirement for a, ^a,
// admits b: the same major version, or for 0.x the same minor, or for
// 0.0.x the same patch.
func cargoCompatible(a, b string) bool {
	x, ok1 := parseSemver(a)
	y, ok2 := parseSemver(b)
	switch {
	case !ok1 || !ok2:
		return true // not ours to judge: cargo refuses what does not fit
	case x.maj != y.maj:
		return false
	case x.maj > 0:
		return true
	case x.min != y.min:
		return false
	case x.min > 0:
		return true
	}
	return x.pat == y.pat
}

func firstVia(e depscope.Entry) string {
	if len(e.Chain) > 1 {
		return depName(e.Chain[0])
	}
	if len(e.Via) > 0 {
		return e.Via[0]
	}
	return ""
}

// depName drops the version of "name@1.2.3" or "@scope/name@1.2.3".
func depName(s string) string {
	if i := strings.LastIndex(s, "@"); i > 0 {
		return s[:i]
	}
	return s
}

// globalParent is the top-level global package a nested one belongs to:
// …/lib/node_modules/X/node_modules/Y → X.
func globalParent(p string) string {
	p = filepath.ToSlash(p)
	i := strings.Index(p, "/node_modules/")
	rest := p[i+len("/node_modules/"):]
	parts := strings.Split(rest, "/")
	if strings.HasPrefix(parts[0], "@") && len(parts) > 1 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

// Status sums up the plans of a finding's locations (contract: fix).
// available when some location can be fixed directly or by regenerating,
// depends_on when none can but one needs a range widened, none_published
// when no location has a fix. A location whose lockfile says too little
// counts as depends_on: pnpm and uv stay there. The versions
// are in the ecosystem's order, as text only when one cannot be compared.
func Status(eco string, plans []Plan) *contract.Fix {
	f := &contract.Fix{Status: "none_published"}
	for _, p := range plans {
		if p.Fixed != "" && !slices.Contains(f.Versions, p.Fixed) {
			f.Versions = append(f.Versions, p.Fixed)
		}
	}
	slices.Sort(f.Versions)
	sorted, comparable := slices.Clone(f.Versions), true
	slices.SortStableFunc(sorted, func(a, b string) int {
		c, err := match.Compare(eco, a, b)
		comparable = comparable && err == nil
		return c
	})
	if comparable {
		f.Versions = sorted
	}
	for _, p := range plans {
		if p.Kind == Direct || p.Kind == Regenerate {
			f.Status = "available"
			return f
		}
	}
	for _, p := range plans {
		if p.Kind == Range || (p.Kind == Unknown && p.Fixed != "") {
			f.Status = "depends_on"
			if f.DependsOn == "" {
				f.DependsOn = p.DependsOn
			}
		}
	}
	return f
}

var leading = regexp.MustCompile(`^v?(\d+)(?:[.+-]|$)`)

// Major reports whether fixed has another major version than installed, in
// the ecosystems where that tells of breaking changes: the installed one
// has no fix, as fixed is the lowest above it.
func Major(eco, installed, fixed string) bool {
	switch eco {
	case "npm", "PyPI", "crates.io", "RubyGems", "Go":
	default:
		return false
	}
	a, b := leading.FindStringSubmatch(installed), leading.FindStringSubmatch(fixed)
	return a != nil && b != nil && a[1] != b[1]
}

// Available reports whether the finding has a simple fix, the input of
// the level.
func Available(f *contract.Fix) bool { return f != nil && f.Status == "available" }
