package fix

import (
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/mod/module"
	gosemver "golang.org/x/mod/semver"

	"github.com/heedguard/heedguard/internal/reason"
)

// The allow-lists of the templates. A value that does not pass leaves its
// location without a command, with the reason. No value may start with
// "-", so none can read as an option.
var (
	npmNameRe  = regexp.MustCompile(`^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$`)
	pypiNameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	crateRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	gemRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	// Gem::Version as RubyGems publishes it: numeric segments, then
	// optional letter segments for a prerelease ("7.0.4.3", "1.0.0.rc1").
	gemVersionRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8}))*(\.[A-Za-z][A-Za-z0-9]{0,30}(\.(0|[1-9][0-9]{0,8}))?)?$`)
	formulaRe    = regexp.MustCompile(`^([a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*/)?[a-z0-9][a-z0-9+._@-]*$`)
	// PEP 440 canonical form: N(.N)*[{a|b|rc}N][.postN][.devN], no local
	// part, no epoch other than the default.
	pep440CanonRe = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*((a|b|rc)(0|[1-9][0-9]*))?(\.post(0|[1-9][0-9]*))?(\.dev(0|[1-9][0-9]*))?$`)
	// Strict semver: no ranges, no tags, no leading v.
	strictSemverRe = semverRe
)

const maxPath = 1024

func noDash(kind, s string) error {
	if s == "" {
		return reason.New("empty", kind)
	}
	if strings.HasPrefix(s, "-") {
		return reason.New("dash", kind)
	}
	return nil
}

func checkName(eco, name string) error {
	if err := noDash("name", name); err != nil {
		return err
	}
	ok := false
	switch eco {
	case "npm":
		ok = len(name) <= 214 && npmNameRe.MatchString(name)
	case "PyPI":
		ok = len(name) <= 200 && pypiNameRe.MatchString(name)
	case "Go":
		ok = module.CheckPath(name) == nil
	case "Homebrew":
		ok = len(name) <= 200 && formulaRe.MatchString(name)
	case "crates.io":
		ok = crateRe.MatchString(name)
	case "RubyGems":
		ok = gemRe.MatchString(name)
	case "VSCode", "VSMarketplace":
		ok = extensionRe.MatchString(name)
	}
	if !ok {
		return reason.New("bad_name", eco)
	}
	return nil
}

// extensionRe is an editor extension's publisher.name.
var extensionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}\.[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// appleVerRe is a release of macOS or Safari: 27.2.1, 18.6.
var appleVerRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$`)

// pyReleaseRe is a CPython release as version managers take it.
var pyReleaseRe = regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,3}((a|b|rc)[0-9]{1,3})?$`)

func checkVersion(eco, v string) error {
	if err := noDash("version", v); err != nil {
		return err
	}
	ok := false
	switch eco {
	case "npm":
		ok = len(v) <= 128 && strictSemverRe.MatchString(v) && !strings.HasPrefix(v, "v")
	case "PyPI":
		ok = len(v) <= 128 && pep440CanonRe.MatchString(v)
	case "Go":
		ok = gosemver.IsValid("v"+strings.TrimPrefix(v, "v")) && !strings.ContainsAny(v, " \t")
	case "crates.io", "Node":
		ok = len(v) <= 128 && strictSemverRe.MatchString(v) && !strings.HasPrefix(v, "v")
	case "RubyGems":
		ok = len(v) <= 128 && gemVersionRe.MatchString(v)
	case "CPython":
		ok = len(v) <= 32 && pyReleaseRe.MatchString(v)
	case "macOS", "Safari":
		ok = appleVerRe.MatchString(v)
	}
	if !ok {
		return reason.New("bad_version", eco)
	}
	return nil
}

// checkPath is the path rule: valid UTF-8, absolute, no control or
// bidirectional characters, at most 1,024 bytes. No backslash either: fish
// takes \' inside single quotes as a quote, so a folder named a\'; cmd; #
// would leave them and run cmd when pasted there.
func checkPath(p string) error {
	switch {
	case p == "":
		return reason.New("path_empty")
	case len(p) > maxPath:
		return reason.New("path_long", strconv.Itoa(maxPath))
	case !utf8.ValidString(p):
		return reason.New("path_utf8")
	case !strings.HasPrefix(p, "/"):
		return reason.New("path_relative")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			return reason.New("path_control")
		}
		if r == '\\' {
			return reason.New("path_backslash")
		}
	}
	return nil
}

// checkWorkspace accepts a workspace folder relative to the lockfile, with
// the path rule on each part and no way out of the project.
func checkWorkspace(w string) error {
	if err := noDash("workspace", w); err != nil {
		return err
	}
	if strings.HasPrefix(w, "/") || path.Clean(w) != w || w == "." || strings.HasPrefix(w, "../") || w == ".." {
		return reason.New("bad_workspace")
	}
	return checkPath("/" + w)
}

// quote puts s between single quotes; a quote inside becomes '\”.
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
