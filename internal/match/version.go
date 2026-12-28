package match

import (
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/google/osv-scalibr/semantic"

	"github.com/heedguard/heedguard/internal/advisories"
)

// version is an installed version, compared with the versions an advisory
// names, by its ecosystem's rules.
type version interface {
	cmp(other string) (int, error)
}

var errVersion = errors.New("version not comparable")

// parseVersion parses an installed version. npm and Go use semver (Go's
// pseudo-versions are semver prereleases), PyPI PEP 440 with epochs, and
// Homebrew its own ordering with the _N revision.
func parseVersion(eco, s string) (version, error) {
	if s == "" || len(s) > 256 {
		return nil, errVersion
	}
	if rules := distroRules(eco); rules != "" {
		if !distroVerRe.MatchString(s) {
			return nil, fmt.Errorf("%w: %q is not a %s version", errVersion, s, eco)
		}
		v, err := semantic.Parse(s, rules)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errVersion, err)
		}
		return semVersion{eco, v}, nil
	}
	switch eco {
	case "Homebrew":
		return parseBrew(s), nil
	case "npm", "PyPI", "Go", "crates.io", "RubyGems", "Node", "CPython", "macOS", "Safari", "VSCode", "VSMarketplace":
		if n, ok := parsePlain(eco, s); ok {
			return &plainVersion{eco: eco, raw: s, n: n}, nil
		}
		if !validVersion(eco, s) {
			return nil, fmt.Errorf("%w: %q is not a %s version", errVersion, s, eco)
		}
		return parseFull(eco, s)
	}
	return nil, fmt.Errorf("%w: no comparison for %s", errVersion, eco)
}

// parseFull parses a valid version with osv-scalibr's rules for eco.
func parseFull(eco, s string) (version, error) {
	// Node.js releases are semver, as npm's; CPython's, PEP 440, which
	// also orders Apple's 27.2 before 27.2.1.
	rules := eco
	// Extensions are semver, as npm's packages.
	if r, ok := map[string]string{"Node": "npm", "CPython": "PyPI", "macOS": "PyPI", "Safari": "PyPI", "VSCode": "npm", "VSMarketplace": "npm"}[eco]; ok {
		rules = r
	}
	v, err := semantic.Parse(s, rules)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errVersion, err)
	}
	return semVersion{eco, v}, nil
}

type semVersion struct {
	eco string
	v   semantic.Version
}

func (s semVersion) cmp(o string) (int, error) {
	if !validVersion(s.eco, o) {
		return 0, fmt.Errorf("%w: %q is not a %s version", errVersion, o, s.eco)
	}
	return s.v.CompareStr(o)
}

// plain is a version of only numbers and dots, the most common by far, padded
// with zeros.
type plain [6]uint32

// plainVersion compares plain versions without osv-scalibr, which reads both
// with regular expressions and big integers every time: a match compares the
// same few thousands of them hundreds of thousands of times. Every ecosystem
// orders them alike: number by number, a missing one being zero.
type plainVersion struct {
	eco, raw string
	n        plain
	full     version // parsed when it meets one that is not plain
}

func (p *plainVersion) cmp(o string) (int, error) {
	if n, ok := parsePlain(p.eco, o); ok {
		return slices.Compare(p.n[:], n[:]), nil
	}
	if p.full == nil {
		v, err := parseFull(p.eco, p.raw)
		if err != nil {
			return 0, err
		}
		p.full = v
	}
	return p.full.cmp(o)
}

// parsePlain reads a plain version, valid in eco (validVersion). Those with
// more numbers, or larger ones, are left to osv-scalibr.
func parsePlain(eco, s string) (n plain, ok bool) {
	most, digits := 3, 9 // semver
	switch eco {
	case "PyPI", "CPython", "RubyGems":
		most = len(n)
	case "macOS", "Safari":
		digits = 3
	}
	at, size := 0, 0
	for i := range len(s) {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			if size++; size > digits {
				return plain{}, false
			}
			n[at] = n[at]*10 + uint32(c-'0')
		case c == '.' && size > 0 && at+1 < most:
			at, size = at+1, 0
		default:
			return plain{}, false
		}
	}
	return n, size > 0
}

// osv-scalibr's parsers are lenient: PyPI takes any text as a "legacy"
// version that sorts before every other, so a broken range would quietly
// read as "not affected". Versions are checked first.
var (
	pep440Re = regexp.MustCompile(`(?i)^v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*` +
		`(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?` +
		`(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?` +
		`(?:[-_.]?dev[-_.]?[0-9]*)?` +
		`(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$`)
	semverRe = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	// Gem::Version: dot-separated segments of digits or letters, with the
	// prerelease letters inside ("1.0.0.rc1", "7.0.4.3"); "-" is not
	// allowed, since Gemfile.lock uses it for the platform.
	gemVersionRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+)*$`)
	// appleVerRe is a release of macOS or Safari: 27.2.1, 18.6.
	appleVerRe = regexp.MustCompile(`^[0-9]{1,3}(?:\.[0-9]{1,3}){0,2}$`)
)

// labelRe is a release with a build label after a hyphen, such as PyTorch's
// "2.6.0-cu124" or "2.6.0-NA" in PyPI advisories.
var labelRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)*)-([A-Za-z][A-Za-z0-9]*)$`)

// localLabel reads an advisory's "X.Y.Z-label", which PEP 440 does not
// admit, as the local version "X.Y.Z+label", which sorts right after X.Y.Z
// and before X.Y.Z.1: the label names a build of that release. Only for
// PyPI, only when the text is not a valid version already (a label such as
// "rc1" or "post1" is), and only for that exact shape; anything else stays
// as it is and is rejected.
func localLabel(eco, s string) string {
	if eco != "PyPI" || s == "" || validVersion(eco, s) {
		return s
	}
	m := labelRe.FindStringSubmatch(s)
	if m == nil {
		return s
	}
	return m[1] + "+" + strings.ToLower(m[2])
}

func validVersion(eco, s string) bool {
	if len(s) > 256 {
		return false
	}
	if distroRules(eco) != "" {
		return distroVerRe.MatchString(s)
	}
	switch eco {
	case "PyPI", "CPython":
		return pep440Re.MatchString(s)
	case "RubyGems":
		return gemVersionRe.MatchString(s)
	case "macOS", "Safari":
		return appleVerRe.MatchString(s)
	}
	return semverRe.MatchString(s)
}

// affects reports whether v, of package key, falls in any of the record's
// affected entries for ecosystem eco. A range it cannot evaluate is an
// error, not a match.
func affects(r *advisories.Record, eco, key, raw string, v version) (bool, error) {
	var errs []error
	for _, a := range r.Affected {
		if a.Package.Ecosystem != eco || advisories.Normalize(eco, a.Package.Name) != key {
			continue
		}
		in, err := entryAffects(a, eco, raw, v)
		if in {
			return true, nil
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return false, errors.Join(errs...)
}

// entryAffects is affects for one affected entry.
func entryAffects(a advisories.Affected, eco, raw string, v version) (bool, error) {
	// The ranges first: the list of versions may have hundreds, and most
	// often it repeats what they say.
	var errs []error
	for _, rg := range a.Ranges {
		in, err := inRange(eco, v, rg)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if in {
			return true, nil
		}
	}
	if slices.Contains(a.Versions, raw) {
		return true, nil
	}
	for _, lv := range a.Versions {
		if c, err := v.cmp(lv); err == nil && c == 0 {
			return true, nil
		}
	}
	return false, errors.Join(errs...)
}

// inRange evaluates one OSV range as the schema says: events sorted by
// version, introduced opens, fixed closes before it, last_affected closes
// after it, and limit bounds the whole range. GIT ranges are not about
// package versions and never match.
func inRange(eco string, v version, rg advisories.Range) (bool, error) {
	if rg.Type != "SEMVER" && rg.Type != "ECOSYSTEM" {
		return false, nil
	}
	evs := slices.Clone(rg.Events)
	for i := range evs {
		e := &evs[i]
		e.Introduced, e.Fixed, e.LastAffected, e.Limit = localLabel(eco, e.Introduced), localLabel(eco, e.Fixed), localLabel(eco, e.LastAffected), localLabel(eco, e.Limit)
	}
	var sortErr error
	slices.SortStableFunc(evs, func(a, b advisories.Event) int {
		av, bv := eventVersion(a), eventVersion(b)
		switch {
		case a.Introduced == "0" && b.Introduced == "0":
			return 0
		case a.Introduced == "0":
			return -1
		case b.Introduced == "0":
			return 1
		}
		pa, err := parseVersion(eco, av)
		if err != nil {
			sortErr = err
			return 0
		}
		c, err := pa.cmp(bv)
		if err != nil {
			sortErr = err
			return 0
		}
		if c == 0 { // at the same version, the range opens before it closes
			return eventRank(a) - eventRank(b)
		}
		return c
	})
	if sortErr != nil {
		return false, sortErr
	}
	affected := false
	for _, e := range evs {
		switch {
		case e.Introduced != "":
			if e.Introduced == "0" {
				affected = true
				continue
			}
			c, err := v.cmp(e.Introduced)
			if err != nil {
				return false, err
			}
			if c >= 0 {
				affected = true
			}
		case e.Fixed != "":
			c, err := v.cmp(e.Fixed)
			if err != nil {
				return false, err
			}
			if c >= 0 {
				affected = false
			}
		case e.LastAffected != "":
			c, err := v.cmp(e.LastAffected)
			if err != nil {
				return false, err
			}
			if c > 0 {
				affected = false
			}
		}
	}
	for _, e := range evs {
		if e.Limit != "" && e.Limit != "*" {
			c, err := v.cmp(e.Limit)
			if err != nil {
				return false, err
			}
			if c >= 0 {
				return false, nil
			}
		}
	}
	return affected, nil
}

func eventVersion(e advisories.Event) string {
	switch {
	case e.Introduced != "":
		return e.Introduced
	case e.Fixed != "":
		return e.Fixed
	case e.LastAffected != "":
		return e.LastAffected
	}
	return e.Limit
}

func eventRank(e advisories.Event) int {
	if e.Introduced != "" {
		return 0
	}
	return 1
}

// describe renders the affected versions of a package, for the log:
// ">=1.0.0 <1.2.3, <=2.0.1, =1.5.0". At most 200 bytes.
func describe(r *advisories.Record, eco, key string) string {
	var parts []string
	for _, a := range r.Affected {
		if a.Package.Ecosystem != eco || advisories.Normalize(eco, a.Package.Name) != key {
			continue
		}
		for _, rg := range a.Ranges {
			if rg.Type != "SEMVER" && rg.Type != "ECOSYSTEM" {
				continue
			}
			lower := ""
			for _, e := range rg.Events {
				switch {
				case e.Introduced != "":
					lower = ""
					if e.Introduced != "0" {
						lower = ">=" + e.Introduced + " "
					}
				case e.Fixed != "":
					parts = append(parts, lower+"<"+e.Fixed)
					lower = "-"
				case e.LastAffected != "":
					parts = append(parts, lower+"<="+e.LastAffected)
					lower = "-"
				}
			}
			if lower != "-" {
				if lower == "" {
					parts = append(parts, "all versions")
				} else {
					parts = append(parts, strings.TrimSpace(lower))
				}
			}
		}
		for i, v := range a.Versions {
			if i == 5 {
				parts = append(parts, fmt.Sprintf("and %d more", len(a.Versions)-5))
				break
			}
			parts = append(parts, "="+v)
		}
	}
	s := strings.Join(parts, ", ")
	if len(s) > 200 {
		s = s[:197] + "..."
	}
	return s
}

// --- Homebrew ---------------------------------------------------------------

// brewVersion follows Homebrew's Version ordering, simplified: numbers
// compare as numbers; alpha, beta, pre and rc (and a1, b2) are prereleases
// and sort before the release; any other word (1.1.1w) sorts after it. The
// _N revision Homebrew appends to a rebuilt formula breaks ties.
type brewVersion struct {
	tokens   []brewToken
	revision int
}

type brewToken struct {
	kind int // brewPre, brewWord, brewNum
	pre  int // alpha < beta < pre < rc
	num  *big.Int
	word string
}

const (
	brewPre = iota
	brewNull
	brewWord
	brewNum
)

var (
	brewRevRe   = regexp.MustCompile(`^(.+)_([0-9]{1,6})$`)
	brewTokenRe = regexp.MustCompile(`(?i)alpha[0-9]*|beta[0-9]*|pre[0-9]*|rc[0-9]*|a[0-9]+|b[0-9]+|[0-9]+|[a-z]+`)
	brewPreRe   = regexp.MustCompile(`(?i)^(alpha|beta|pre|rc|a|b)([0-9]*)$`)
)

func parseBrew(s string) brewVersion {
	var v brewVersion
	if m := brewRevRe.FindStringSubmatch(s); m != nil {
		s = m[1]
		v.revision, _ = strconv.Atoi(m[2])
	}
	for _, t := range brewTokenRe.FindAllString(s, 64) {
		switch m := brewPreRe.FindStringSubmatch(t); {
		case m != nil && (len(m[1]) > 1 || m[2] != ""):
			n := new(big.Int)
			n.SetString("0"+m[2], 10)
			v.tokens = append(v.tokens, brewToken{kind: brewPre, pre: preRank(strings.ToLower(m[1])), num: n})
		case t[0] >= '0' && t[0] <= '9':
			n := new(big.Int)
			n.SetString(t, 10)
			v.tokens = append(v.tokens, brewToken{kind: brewNum, num: n})
		default:
			v.tokens = append(v.tokens, brewToken{kind: brewWord, word: strings.ToLower(t)})
		}
	}
	return v
}

func preRank(s string) int {
	switch s {
	case "alpha", "a":
		return 0
	case "beta", "b":
		return 1
	case "pre":
		return 2
	}
	return 3 // rc
}

func (v brewVersion) cmp(o string) (int, error) {
	w := parseBrew(o)
	for i := range max(len(v.tokens), len(w.tokens)) {
		a, b := brewToken{kind: brewNull}, brewToken{kind: brewNull}
		if i < len(v.tokens) {
			a = v.tokens[i]
		}
		if i < len(w.tokens) {
			b = w.tokens[i]
		}
		if c := cmpBrewToken(a, b); c != 0 {
			return c, nil
		}
	}
	switch {
	case v.revision < w.revision:
		return -1, nil
	case v.revision > w.revision:
		return 1, nil
	}
	return 0, nil
}

func cmpBrewToken(a, b brewToken) int {
	if a.kind != b.kind {
		if a.kind < b.kind {
			return -1
		}
		return 1
	}
	switch a.kind {
	case brewNum:
		return a.num.Cmp(b.num)
	case brewPre:
		if a.pre != b.pre {
			if a.pre < b.pre {
				return -1
			}
			return 1
		}
		return a.num.Cmp(b.num)
	case brewWord:
		return strings.Compare(a.word, b.word)
	}
	return 0
}

// distroVerRe is a dpkg, rpm or apk version, with an optional epoch: what
// the server inventory accepts (internal/inventory) and the advisories use.
var distroVerRe = regexp.MustCompile(`^([0-9]{1,10}:)?[A-Za-z0-9][A-Za-z0-9.+~^_-]{0,199}$`)

// distroRules is the comparison of a distribution release's packages
// (osv-scalibr's matched dpkg, rpm and apk on 10,832 pairs), or ""
// for any other ecosystem. Raspbian is matched as Debian.
func distroRules(eco string) string {
	if _, ok := advisories.UbuntuRelease(eco); ok {
		return "Debian"
	}
	base, ok := advisories.DistroRelease(eco)
	if !ok {
		return ""
	}
	return base // Debian, Alpine, Rocky Linux and AlmaLinux are osv-scalibr's names
}
