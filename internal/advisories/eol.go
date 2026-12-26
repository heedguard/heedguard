package advisories

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The release calendars of the runtimes: which lines are no longer
// supported. A line without support stops appearing in new advisories,
// which does not make it safe. Each comes from the project
// itself, is downloaded whole with an ETag and kept as a list of lines.
const (
	EOLNode   = "EOL-Node"
	EOLPython = "EOL-CPython"
	EOLGo     = "EOL-Go"

	// Node.js's release schedule, from its Release working group.
	DefaultEOLNodeURL = "https://raw.githubusercontent.com/nodejs/Release/main/schedule.json"
	// The Python release cycle of the devguide, served by peps.python.org.
	DefaultEOLPythonURL = "https://peps.python.org/api/release-cycle.json"
	// The Go releases still supported: the two newest major releases.
	DefaultEOLGoURL = "https://go.dev/dl/?mode=json"

	eolFile = "lines.json.gz"
	maxEOL  = 4 << 20
)

// Line is one release line of a runtime: "22" for Node.js, "3.12" for
// Python, "1.27" for Go.
type Line struct {
	Line string `json:"line"`
	// End is when it stops getting fixes: a day (Node.js) or a month
	// (Python); "" when not known.
	End string `json:"end,omitempty"`
	// LTS is when a Node.js line became long-term support, "" if never.
	LTS string `json:"lts,omitempty"`
	// Start is when its first release came out, "" if not known.
	Start string `json:"start,omitempty"`
	// Status is Python's: feature, prerelease, bugfix, security or
	// end-of-life; "supported" for the Go releases listed.
	Status string `json:"status,omitempty"`
}

// EOLSources maps each calendar to its runtime, as inventory names them.
var EOLSources = map[string]string{EOLNode: "node", EOLPython: "python", EOLGo: "go"}

// Companions: a calendar is downloaded when its runtime, or a Homebrew
// formula that may be one of its lines, was inventoried.
func init() {
	Companions[Node] = append(Companions[Node], EOLNode)
	Companions[CPython] = append(Companions[CPython], EOLPython)
	Companions["Go"] = append(Companions["Go"], EOLGo)
	Companions[Homebrew] = append(Companions[Homebrew], EOLNode, EOLPython, EOLGo)
}

var (
	nodeLineRe  = regexp.MustCompile(`^v([0-9]{1,3})$`)
	dayRe       = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	monthRe     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}(-[0-9]{2})?$`)
	pyLineRe    = regexp.MustCompile(`^[0-9]\.[0-9]{1,2}$`)
	pyStatuses  = []string{"feature", "prerelease", "bugfix", "security", "end-of-life"}
	goReleaseRe = regexp.MustCompile(`^go(1\.[0-9]{1,3})(\.[0-9]{1,3})?$`)
)

// parseNodeSchedule reads Node.js's schedule.json. A line whose fields do
// not fit is skipped.
func parseNodeSchedule(body []byte) ([]Line, int, error) {
	var doc map[string]map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, fmt.Errorf("%w: schedule.json: %v", ErrRejected, err)
	}
	var out []Line
	skipped := 0
	for k, v := range doc {
		m := nodeLineRe.FindStringSubmatch(k)
		start, _ := v["start"].(string)
		end, _ := v["end"].(string)
		lts, _ := v["lts"].(string)
		if m == nil || !dayRe.MatchString(start) || !dayRe.MatchString(end) || lts != "" && !dayRe.MatchString(lts) {
			skipped++
			continue
		}
		out = append(out, Line{Line: m[1], Start: start, End: end, LTS: lts})
	}
	return out, skipped, nil
}

// parsePythonCycle reads the devguide's release-cycle.json.
func parsePythonCycle(body []byte) ([]Line, int, error) {
	var doc map[string]map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, fmt.Errorf("%w: release-cycle.json: %v", ErrRejected, err)
	}
	var out []Line
	skipped := 0
	for k, v := range doc {
		status, _ := v["status"].(string)
		end, _ := v["end_of_life"].(string)
		start, _ := v["first_release"].(string)
		if !pyLineRe.MatchString(k) || !slices.Contains(pyStatuses, status) || end != "" && !monthRe.MatchString(end) ||
			start != "" && !monthRe.MatchString(start) {
			skipped++
			continue
		}
		out = append(out, Line{Line: k, Start: start, End: end, Status: status})
	}
	return out, skipped, nil
}

// parseGoReleases reads go.dev/dl/?mode=json: the stable releases listed
// are the lines still supported.
func parseGoReleases(body []byte) ([]Line, int, error) {
	var doc []struct {
		Version string `json:"version"`
		Stable  bool   `json:"stable"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, fmt.Errorf("%w: go.dev/dl: %v", ErrRejected, err)
	}
	var out []Line
	skipped := 0
	for _, r := range doc {
		m := goReleaseRe.FindStringSubmatch(r.Version)
		if m == nil {
			skipped++
			continue
		}
		if !r.Stable || slices.ContainsFunc(out, func(l Line) bool { return l.Line == m[1] }) {
			continue
		}
		out = append(out, Line{Line: m[1], Status: "supported"})
	}
	return out, skipped, nil
}

// syncEOL downloads one calendar. The previous copy is kept when the new
// one cannot be read or lost more than half of its lines.
func (u *Updater) syncEOL(ctx context.Context, eco string, wm watermark) (res Result) {
	name := "eol-" + EOLSources[eco]
	res = Result{Name: name}
	c := &counter{}
	ph := newPhases()
	defer func() { res.Bytes, res.Phases = c.n, ph.d }()
	fail := func(err error) Result {
		res.Mode, res.Err = "error", err
		if errors.Is(err, ErrRejected) {
			res.Mode = "rejected"
		}
		return res
	}
	url, parse := u.EOLNodeURL, parseNodeSchedule
	switch eco {
	case EOLPython:
		url, parse = u.EOLPythonURL, parsePythonCycle
	case EOLGo:
		url, parse = u.EOLGoURL, parseGoReleases
	}
	dir := filepath.Join(u.dir, eco)
	m, err := readMeta(dir)
	ok := err == nil
	if ok {
		if _, err := os.Stat(filepath.Join(dir, eolFile)); err != nil {
			ok = false
		}
	}
	hdr := map[string]string{}
	if ok && m.ETag != "" {
		hdr["If-None-Match"] = m.ETag
	}
	resp, err := u.get(ctx, url, hdr)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && ok {
		ph.mark("download")
		res.Mode, res.Records, res.NewestModified = "unchanged", m.Records, m.Newest
		return res
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("%s: HTTP %d", name, resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(countingReader{resp.Body, c}, maxEOL+1))
	if err != nil {
		return fail(err)
	}
	if len(body) > maxEOL {
		return fail(fmt.Errorf("%s: over the limit of %d bytes", name, maxEOL))
	}
	ph.mark("download")
	lines, skipped, err := parse(body)
	if err != nil {
		return fail(fmt.Errorf("%s: %w", name, err))
	}
	old := wm.Records
	if ok {
		old = max(old, m.Records)
	}
	if len(lines) == 0 || len(lines) < old/2 {
		return fail(fmt.Errorf("%w: %s has %d lines, the copy %d", ErrRejected, name, len(lines), old))
	}
	slices.SortFunc(lines, func(a, b Line) int { return compareLines(a.Line, b.Line) })
	ph.mark("parse")
	newest := u.Now().UTC().Truncate(time.Second)
	if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil && !t.After(newest) {
		newest = t.UTC()
	}
	if !wm.NewestModified.IsZero() && newest.Before(wm.NewestModified) {
		newest = wm.NewestModified // a mirror's older date is not a rollback of the list
	}
	if err := writeGz(filepath.Join(dir, eolFile), lines); err != nil {
		return fail(err)
	}
	// An empty index: Lookup takes the ecosystem as downloaded.
	if err := writeGz(filepath.Join(dir, indexFile), map[string][]string{}); err != nil {
		return fail(err)
	}
	if err := writeMeta(dir, ecoMeta{ETag: resp.Header.Get("ETag"), Records: len(lines), Newest: newest, Cursor: newest}); err != nil {
		return fail(err)
	}
	ph.mark("write")
	res.Mode, res.Records, res.RecordsChanged, res.RecordsSkipped, res.NewestModified = "full", len(lines), len(lines), skipped, newest
	return res
}

// EOL returns the release lines of a runtime ("node", "python", "go"), or
// ErrNotDownloaded.
func (d *DB) EOL(runtime string) (Calendar, error) {
	for eco, rt := range EOLSources {
		if rt != runtime {
			continue
		}
		var lines []Line
		err := readGz(filepath.Join(d.dir, eco, eolFile), &lines)
		if errors.Is(err, os.ErrNotExist) {
			return Calendar{}, ErrNotDownloaded
		}
		return Calendar{Runtime: runtime, Lines: lines}, err
	}
	return Calendar{}, fmt.Errorf("no calendar for %q", runtime)
}

// Calendar is the release lines of one runtime, oldest first.
type Calendar struct {
	Runtime string
	Lines   []Line
}

// Support is what a calendar says of an installed version.
type Support struct {
	Line string // the version's line
	// Unsupported is set only when the calendar says so; a line it does
	// not know counts as supported.
	Unsupported bool
	Since       string // when its support ended, "" if not known
	MoveTo      string // the line to move to, "" if none is known
}

// Check says whether the line of an installed version still gets fixes on
// the day now.
func (c Calendar) Check(version string, now time.Time) Support {
	line := LineOf(c.Runtime, version)
	s := Support{Line: line}
	if line == "" {
		return s
	}
	today := now.UTC().Format("2006-01-02")
	switch c.Runtime {
	case "node":
		for _, l := range c.Lines {
			if l.Line == line {
				s.Unsupported, s.Since = l.End <= today, l.End
			}
			// The newest line in long-term support today.
			if l.LTS != "" && l.LTS <= today && today < l.End {
				s.MoveTo = l.Line
			}
		}
	case "python":
		for _, l := range c.Lines {
			if l.Line == line {
				s.Unsupported, s.Since = l.Status == "end-of-life", l.End
			}
			if l.Status == "bugfix" {
				s.MoveTo = l.Line
			}
		}
	case "go":
		// The two newest releases are supported; an older one is not, a
		// newer one (a release candidate) is not counted.
		if len(c.Lines) == 0 {
			return s
		}
		oldest, newest := c.Lines[0].Line, c.Lines[len(c.Lines)-1].Line
		s.Unsupported, s.MoveTo = compareLines(line, oldest) < 0, newest
	}
	if !s.Unsupported {
		s.Since, s.MoveTo = "", ""
	}
	return s
}

// LineOf is the release line of a runtime version: "22" of "22.10.0",
// "3.12" of "3.12.4", "1.22" of "1.22.0" or "1.22rc1"; "" if it does not
// look like one.
func LineOf(runtime, version string) string {
	parts := strings.SplitN(version, ".", 3)
	num := func(s string) bool { _, err := strconv.Atoi(s); return err == nil && len(s) <= 3 }
	switch runtime {
	case "node":
		if num(parts[0]) {
			return parts[0]
		}
	case "python", "go":
		if len(parts) < 2 || !num(parts[0]) {
			return ""
		}
		minor := parts[1]
		if i := strings.IndexFunc(minor, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
			minor = minor[:i]
		}
		if num(minor) {
			return parts[0] + "." + minor
		}
	}
	return ""
}

// compareLines orders "1.9" before "1.22".
func compareLines(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x - y
		}
	}
	return 0
}
