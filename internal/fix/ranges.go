package fix

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/heedguard/heedguard/internal/match"
)

// errRange means a declared range cannot be evaluated: a tag, a URL, a
// git reference, a workspace link or plain junk. The caller then cannot
// say the fixed version fits, and does not.
var errRange = errors.New("range not evaluable")

// Fits reports whether version satisfies the range a lockfile declares,
// with the rules of the ecosystem's package manager: node-semver for npm,
// PEP 440 specifiers (plus poetry's ^ and ~) for PyPI.
func Fits(eco, rng, version string) (bool, error) {
	if len(rng) > 256 {
		return false, errRange
	}
	switch eco {
	case "npm":
		v, ok := parseSemver(version)
		if !ok {
			return false, fmt.Errorf("%w: version %q", errRange, version)
		}
		return npmSatisfies(rng, v)
	case "PyPI":
		return pyFits(rng, version)
	case "RubyGems":
		return gemFits(rng, version)
	}
	return false, fmt.Errorf("%w: no ranges for %s", errRange, eco)
}

// ---------- RubyGems (Gem::Requirement) ----------

var gemClauseRe = regexp.MustCompile(`^(=|!=|>=|<=|>|<|~>)?\s*([0-9][0-9A-Za-z.]*)$`)

// gemFits evaluates a Gemfile.lock requirement: clauses joined by ",",
// all of which must hold. A prerelease never fits: bundler does not pick
// one unless asked.
func gemFits(rng, version string) (bool, error) {
	if strings.ContainsFunc(version, unicode.IsLetter) {
		return false, nil
	}
	for _, cl := range strings.Split(rng, ",") {
		m := gemClauseRe.FindStringSubmatch(strings.TrimSpace(cl))
		if m == nil {
			return false, fmt.Errorf("%w: %q", errRange, cl)
		}
		op, spec := m[1], m[2]
		c, err := match.Compare("RubyGems", version, spec)
		if err != nil {
			return false, fmt.Errorf("%w: %v", errRange, err)
		}
		var ok bool
		switch op {
		case "", "=":
			ok = c == 0
		case "!=":
			ok = c != 0
		case ">":
			ok = c > 0
		case ">=":
			ok = c >= 0
		case "<":
			ok = c < 0
		case "<=":
			ok = c <= 0
		case "~>":
			// ~> 2.2.4 is >= 2.2.4, < 2.3; ~> 2 is >= 2, < 3.
			var parts []string
			for _, s := range strings.Split(spec, ".") {
				if strings.IndexFunc(s, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
					break
				}
				parts = append(parts, s)
			}
			if len(parts) > 1 {
				parts = parts[:len(parts)-1]
			}
			u, err := match.Compare("RubyGems", version, strings.Join(bump(parts), "."))
			if err != nil {
				return false, fmt.Errorf("%w: %v", errRange, err)
			}
			ok = c >= 0 && u < 0
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

// gemCapped reports whether a requirement has an upper bound. One that
// cannot be read has none to tell of.
func gemCapped(rng string) bool {
	capped := false
	for _, cl := range strings.Split(rng, ",") {
		m := gemClauseRe.FindStringSubmatch(strings.TrimSpace(cl))
		if m == nil || len(rng) > 256 {
			return false
		}
		switch m[1] {
		case "", "=", "<", "<=", "~>":
			capped = true
		}
	}
	return capped
}

// ---------- npm (node-semver) ----------

type semver struct {
	maj, min, pat int64
	pre           []string
}

var semverRe = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)

func parseSemver(s string) (semver, bool) {
	m := semverRe.FindStringSubmatch(s)
	if m == nil {
		return semver{}, false
	}
	var v semver
	var err error
	if v.maj, err = strconv.ParseInt(m[1], 10, 64); err != nil {
		return v, false
	}
	if v.min, err = strconv.ParseInt(m[2], 10, 64); err != nil {
		return v, false
	}
	if v.pat, err = strconv.ParseInt(m[3], 10, 64); err != nil {
		return v, false
	}
	if m[4] != "" {
		v.pre = strings.Split(m[4], ".")
	}
	return v, true
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (a semver) cmp(b semver) int {
	if c := cmpInt(a.maj, b.maj); c != 0 {
		return c
	}
	if c := cmpInt(a.min, b.min); c != 0 {
		return c
	}
	if c := cmpInt(a.pat, b.pat); c != 0 {
		return c
	}
	switch {
	case len(a.pre) == 0 && len(b.pre) == 0:
		return 0
	case len(a.pre) == 0:
		return 1
	case len(b.pre) == 0:
		return -1
	}
	for i := 0; i < len(a.pre) && i < len(b.pre); i++ {
		x, y := a.pre[i], b.pre[i]
		xn, xerr := strconv.ParseInt(x, 10, 64)
		yn, yerr := strconv.ParseInt(y, 10, 64)
		switch {
		case xerr == nil && yerr == nil:
			if c := cmpInt(xn, yn); c != 0 {
				return c
			}
		case xerr == nil:
			return -1
		case yerr == nil:
			return 1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return cmpInt(int64(len(a.pre)), int64(len(b.pre)))
}

// comparator is one bound: op is <, <=, >, >= or =.
type comparator struct {
	op string
	v  semver
}

func (c comparator) test(v semver) bool {
	r := v.cmp(c.v)
	switch c.op {
	case "<":
		return r < 0
	case "<=":
		return r <= 0
	case ">":
		return r > 0
	case ">=":
		return r >= 0
	}
	return r == 0
}

// partial is a version that may be missing parts or use x, X or *.
type partial struct {
	n   [3]int64
	set int // how many leading parts are numbers
	pre []string
}

var partialRe = regexp.MustCompile(`^v?(\*|x|X|0|[1-9][0-9]*)(?:\.(\*|x|X|0|[1-9][0-9]*)(?:\.(\*|x|X|0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?)?)?$`)

func parsePartial(s string) (partial, bool) {
	var p partial
	if s == "" {
		return p, true
	}
	m := partialRe.FindStringSubmatch(s)
	if m == nil {
		return p, false
	}
	for i := 0; i < 3; i++ {
		x := m[i+1]
		if x == "" || x == "*" || x == "x" || x == "X" {
			break
		}
		n, err := strconv.ParseInt(x, 10, 64)
		if err != nil {
			return p, false
		}
		p.n[i] = n
		p.set = i + 1
	}
	if m[4] != "" {
		if p.set < 3 {
			return p, false
		}
		p.pre = strings.Split(m[4], ".")
	}
	return p, true
}

func (p partial) lo() semver { return semver{p.n[0], p.n[1], p.n[2], p.pre} }

// next is the lowest version above everything the partial matches, as an
// exclusive upper bound ("-0" so prereleases of it stay out).
func (p partial) next() semver {
	switch p.set {
	case 1:
		return semver{p.n[0] + 1, 0, 0, []string{"0"}}
	case 2:
		return semver{p.n[0], p.n[1] + 1, 0, []string{"0"}}
	}
	return semver{p.n[0], p.n[1], p.n[2] + 1, []string{"0"}}
}

var opRe = regexp.MustCompile(`^(<=|>=|<|>|=|~>|~|\^)?\s*(.*)$`)

// npmSatisfies is node-semver's satisfies() without the loose and
// includePrerelease options, which npm does not use for installs.
func npmSatisfies(rng string, v semver) (bool, error) {
	rng = strings.TrimSpace(rng)
	if strings.HasPrefix(rng, "npm:") {
		// An alias: "npm:real-name@range".
		i := strings.LastIndex(rng, "@")
		if i <= len("npm:") {
			return false, errRange
		}
		rng = rng[i+1:]
	}
	any := false
	for _, set := range strings.Split(rng, "||") {
		cs, err := parseSet(strings.TrimSpace(set))
		if err != nil {
			return false, err
		}
		if testSet(cs, v) {
			any = true
		}
	}
	return any, nil
}

func parseSet(s string) ([]comparator, error) {
	if s == "" || s == "*" || s == "x" || s == "X" {
		return []comparator{{">=", semver{}}}, nil
	}
	// Hyphen range.
	if parts := strings.Split(s, " - "); len(parts) == 2 {
		a, ok1 := parsePartial(strings.TrimSpace(parts[0]))
		b, ok2 := parsePartial(strings.TrimSpace(parts[1]))
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("%w: %q", errRange, s)
		}
		cs := []comparator{{">=", a.lo()}}
		switch {
		case b.set == 0:
		case b.set < 3:
			cs = append(cs, comparator{"<", b.next()})
		default:
			cs = append(cs, comparator{"<=", b.lo()})
		}
		return cs, nil
	}
	// Operators may be separated from their version by spaces: join them.
	fields := strings.Fields(s)
	var toks []string
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		if strings.Trim(f, "<>=~^") == "" && i+1 < len(fields) {
			f += fields[i+1]
			i++
		}
		toks = append(toks, f)
	}
	var cs []comparator
	for _, t := range toks {
		m := opRe.FindStringSubmatch(t)
		op, p, ok := m[1], m[2], false
		var pv partial
		if pv, ok = parsePartial(p); !ok {
			return nil, fmt.Errorf("%w: %q", errRange, t)
		}
		cs = append(cs, expand(op, pv)...)
	}
	return cs, nil
}

func expand(op string, p partial) []comparator {
	lo := p.lo()
	switch op {
	case "~", "~>":
		if p.set == 0 {
			return []comparator{{">=", semver{}}}
		}
		up := partial{n: p.n, set: min(p.set, 2)}
		return []comparator{{">=", lo}, {"<", up.next()}}
	case "^":
		if p.set == 0 {
			return []comparator{{">=", semver{}}}
		}
		var up semver
		switch {
		case p.n[0] != 0 || p.set == 1:
			up = semver{p.n[0] + 1, 0, 0, []string{"0"}}
		case p.n[1] != 0 || p.set == 2:
			up = semver{0, p.n[1] + 1, 0, []string{"0"}}
		default:
			up = semver{0, 0, p.n[2] + 1, []string{"0"}}
		}
		return []comparator{{">=", lo}, {"<", up}}
	case "", "=":
		if p.set == 0 {
			return []comparator{{">=", semver{}}}
		}
		if p.set < 3 {
			return []comparator{{">=", lo}, {"<", p.next()}}
		}
		return []comparator{{"=", lo}}
	case ">":
		if p.set == 0 {
			return []comparator{{"<", semver{0, 0, 0, []string{"0"}}}} // nothing
		}
		if p.set < 3 {
			return []comparator{{">=", p.next()}}
		}
		return []comparator{{">", lo}}
	case ">=":
		return []comparator{{">=", lo}}
	case "<":
		if p.set == 0 {
			return []comparator{{"<", semver{0, 0, 0, []string{"0"}}}}
		}
		if p.set < 3 {
			return []comparator{{"<", semver{lo.maj, lo.min, lo.pat, []string{"0"}}}}
		}
		return []comparator{{"<", lo}}
	case "<=":
		if p.set == 0 {
			return []comparator{{">=", semver{}}}
		}
		if p.set < 3 {
			return []comparator{{"<", p.next()}}
		}
		return []comparator{{"<=", lo}}
	}
	return nil
}

func testSet(cs []comparator, v semver) bool {
	for _, c := range cs {
		if !c.test(v) {
			return false
		}
	}
	if len(v.pre) == 0 {
		return true
	}
	// A prerelease only satisfies a set that names a prerelease of the
	// same major.minor.patch.
	for _, c := range cs {
		if len(c.v.pre) > 0 && c.v.maj == v.maj && c.v.min == v.min && c.v.pat == v.pat {
			return true
		}
	}
	return false
}

// ---------- PyPI (PEP 440 and poetry) ----------

var (
	pyClauseRe = regexp.MustCompile(`^(===|~=|==|!=|<=|>=|<|>|\^|~)?\s*([0-9A-Za-z.!+*_-]+)$`)
	pyPreRe    = regexp.MustCompile(`(?i)(a|b|c|rc|alpha|beta|pre|preview|dev)[-_.]?[0-9]*`)
	pyRelRe    = regexp.MustCompile(`^(?:[0-9]+!)?([0-9]+(?:\.[0-9]+)*)`)
)

// pyFits evaluates a PEP 440 specifier set ("a,b"), with poetry's "||"
// alternatives and its ^, ~ and bare-version forms. A prerelease candidate
// never fits: PEP 440 excludes them unless asked, and being wrong here
// would promise that regenerating the lockfile fixes the advisory.
func pyFits(rng, version string) (bool, error) {
	if pyPreRe.MatchString(strings.TrimLeft(version, "0123456789.!")) {
		return false, nil
	}
	any := false
	for _, alt := range strings.Split(rng, "||") {
		alt = strings.TrimSpace(alt)
		if alt == "" || alt == "*" {
			any = true
			continue
		}
		ok := true
		for _, cl := range strings.Split(alt, ",") {
			fit, err := pyClause(strings.TrimSpace(cl), version)
			if err != nil {
				return false, err
			}
			ok = ok && fit
		}
		any = any || ok
	}
	return any, nil
}

func pyCmp(a, b string) (int, error) { return match.Compare("PyPI", a, b) }

func pyClause(cl, v string) (bool, error) {
	if cl == "*" {
		return true, nil
	}
	m := pyClauseRe.FindStringSubmatch(cl)
	if m == nil {
		return false, fmt.Errorf("%w: %q", errRange, cl)
	}
	op, spec := m[1], m[2]
	if strings.HasSuffix(spec, ".*") {
		if op != "==" && op != "!=" && op != "" {
			return false, fmt.Errorf("%w: %q", errRange, cl)
		}
		in, err := pyPrefix(strings.TrimSuffix(spec, ".*"), v)
		if err != nil {
			return false, err
		}
		return in == (op != "!="), nil
	}
	if strings.Contains(spec, "*") {
		return false, fmt.Errorf("%w: %q", errRange, cl)
	}
	c, err := pyCmp(v, spec)
	if err != nil {
		return false, fmt.Errorf("%w: %v", errRange, err)
	}
	switch op {
	case "", "==", "===":
		return c == 0, nil
	case "!=":
		return c != 0, nil
	case "<":
		return c < 0, nil
	case "<=":
		return c <= 0, nil
	case ">":
		return c > 0, nil
	case ">=":
		return c >= 0, nil
	case "~=", "~", "^":
		rel := pyRelRe.FindStringSubmatch(spec)
		if rel == nil || c < 0 {
			return false, nil
		}
		parts := strings.Split(rel[1], ".")
		var upper []string
		switch op {
		case "~=":
			if len(parts) < 2 {
				return false, fmt.Errorf("%w: %q", errRange, cl)
			}
			upper = bump(parts[:len(parts)-1])
		case "~": // poetry: ~1.2.3 and ~1.2 allow patch changes, ~1 minor ones
			if len(parts) == 1 {
				upper = bump(parts)
			} else {
				upper = bump(parts[:2])
			}
		case "^": // poetry: up to the next change of the first non-zero part
			i := 0
			for i < len(parts)-1 && parts[i] == "0" {
				i++
			}
			upper = bump(parts[:i+1])
		}
		u, err := pyCmp(v, strings.Join(upper, ".")+".dev0")
		if err != nil {
			return false, fmt.Errorf("%w: %v", errRange, err)
		}
		return u < 0, nil
	}
	return false, fmt.Errorf("%w: %q", errRange, cl)
}

// bump increments the last part: ["1","2"] -> ["1","3"].
func bump(parts []string) []string {
	out := append([]string(nil), parts...)
	n, _ := strconv.Atoi(out[len(out)-1])
	out[len(out)-1] = strconv.Itoa(n + 1)
	return out
}

// pyPrefix reports whether v's release starts with the prefix of a
// wildcard (== 1.2.*), comparing release segments numerically.
func pyPrefix(prefix, v string) (bool, error) {
	pm, vm := pyRelRe.FindStringSubmatch(prefix), pyRelRe.FindStringSubmatch(v)
	if pm == nil || vm == nil || pm[0] != prefix {
		return false, fmt.Errorf("%w: %q", errRange, prefix)
	}
	ps, vs := strings.Split(pm[1], "."), strings.Split(vm[1], ".")
	for i, p := range ps {
		a, _ := strconv.Atoi(p)
		b := 0
		if i < len(vs) {
			b, _ = strconv.Atoi(vs[i])
		}
		if a != b {
			return false, nil
		}
	}
	return true, nil
}
