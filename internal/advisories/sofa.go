package advisories

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MacOS and Safari are Apple's operating system and browser, from SOFA's
// feeds (sofafeed.macadmins.io, Apache-2.0). OSV does not carry
// them. Each security release of the feed becomes one record whose aliases
// are the CVEs it fixes, so a Mac behind gets one finding per update it
// lacks.
const (
	MacOS            = "macOS"
	Safari           = "Safari"
	DefaultMacOSURL  = "https://sofafeed.macadmins.io/v2/macos_data_feed.json"
	DefaultSafariURL = "https://sofafeed.macadmins.io/v2/safari_data_feed.json"
	maxAppleCVEs     = 2000 // per release; the largest had 170 in 2026
)

// appleVerRe is a release of macOS or Safari: 27.2.1, 18.6.
var appleVerRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){0,2}$`)

type sofaRelease struct {
	ProductVersion string                     `json:"ProductVersion"`
	ReleaseDate    string                     `json:"ReleaseDate"`
	CVEs           map[string]json.RawMessage `json:"CVEs"`
	Advisory       *struct {
		Severity string `json:"Severity"`
	} `json:"Advisory"`
}

type sofaLine struct {
	OSVersion        string        `json:"OSVersion"`  // macOS: "Golden Gate 27"
	AppVersion       string        `json:"AppVersion"` // Safari: "Safari 27"
	SecurityReleases []sofaRelease `json:"SecurityReleases"`
}

type sofaDoc struct {
	OSVersions  []sofaLine `json:"OSVersions"`
	AppVersions []sofaLine `json:"AppVersions"`
}

func (u *Updater) syncMacOS(ctx context.Context, wm watermark) Result {
	return u.syncFeed(ctx, wm, feed{name: "sofa-macOS", eco: MacOS, url: u.MacOSURL, max: u.MaxSOFA, parse: sofaParser(MacOS)})
}

func (u *Updater) syncSafari(ctx context.Context, wm watermark) Result {
	return u.syncFeed(ctx, wm, feed{name: "sofa-Safari", eco: Safari, url: u.SafariURL, max: u.MaxSOFA, parse: sofaParser(Safari)})
}

func sofaParser(eco string) func([]byte, map[string]*Record) (map[string]*Record, int, error) {
	return func(b []byte, old map[string]*Record) (map[string]*Record, int, error) { return parseSOFA(eco, b, old) }
}

var appleSeverity = map[string]string{"low": "LOW", "medium": "MODERATE", "high": "HIGH", "critical": "CRITICAL"}

// parseSOFA turns a feed into one record per security release.
//
// macOS's major versions get fixes side by side (15.8.3, 26.7.3 and
// 27.2.1 came out the same day), and staying on an older one is a choice
// Apple supports: a release fixes its own major version only, from X.0.
// Safari is one sequence instead, a major replacing the one before, so a
// release fixes every earlier version.
//
// A release with a version of another form is left out. A feed in which
// the newest release of a major version goes back, or disappears, is
// rejected: it would hide fixes the copy already knows.
func parseSOFA(eco string, body []byte, old map[string]*Record) (map[string]*Record, int, error) {
	var doc sofaDoc
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&doc); err != nil {
		return nil, 0, err
	}
	lines := doc.OSVersions
	if eco == Safari {
		lines = doc.AppVersions
	}
	if len(lines) == 0 {
		return nil, 0, fmt.Errorf("%w: no versions in the feed", ErrRejected)
	}
	recs, skipped := map[string]*Record{}, 0
	for _, l := range lines {
		for _, rel := range l.SecurityReleases {
			r, ok := sofaRecord(eco, rel)
			if !ok {
				skipped++
				continue
			}
			if r != nil {
				recs[r.ID] = r
			}
		}
	}
	if err := checkNewest(eco, old, recs); err != nil {
		return nil, 0, err
	}
	return recs, skipped, nil
}

// sofaRecord turns one release into a record; nil without CVEs or for
// the first release of a macOS major version, which fixes nothing within
// it. ok is false for a release that cannot be read.
func sofaRecord(eco string, rel sofaRelease) (r *Record, ok bool) {
	v := rel.ProductVersion
	if !appleVerRe.MatchString(v) || len(rel.CVEs) > maxAppleCVEs {
		return nil, false
	}
	pub, err := time.Parse(time.RFC3339, rel.ReleaseDate)
	if err != nil {
		return nil, false
	}
	if len(rel.CVEs) == 0 {
		return nil, true
	}
	major, _, _ := strings.Cut(v, ".")
	introduced := "0"
	if eco == MacOS {
		if appleCmp(v, major+".0") <= 0 {
			return nil, true
		}
		introduced = major + ".0"
	}
	r = &Record{ID: "SOFA-" + eco + "-" + v, Modified: time.Unix(1, 0), Published: pub.UTC()}
	for c := range rel.CVEs {
		if !cveRe.MatchString(c) {
			return nil, false
		}
		r.Aliases = append(r.Aliases, c)
	}
	sort.Strings(r.Aliases)
	if rel.Advisory != nil {
		r.DatabaseSpecific.Severity = appleSeverity[strings.ToLower(rel.Advisory.Severity)]
	}
	r.Affected = []Affected{{Package: Package{Ecosystem: eco, Name: eco},
		Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: introduced}, {Fixed: v}}}}}}
	if r.validate() != nil {
		return nil, false
	}
	return r, true
}

// checkNewest rejects a feed whose newest release of a major version (of
// Safari, of all of it) is older than the copy's.
func checkNewest(eco string, old, recs map[string]*Record) error {
	newest := func(m map[string]*Record) map[string]string {
		out := map[string]string{}
		for id := range m {
			v, ok := strings.CutPrefix(id, "SOFA-"+eco+"-")
			if !ok {
				continue
			}
			k := ""
			if eco == MacOS {
				k, _, _ = strings.Cut(v, ".")
			}
			if cur, ok := out[k]; !ok || appleCmp(v, cur) > 0 {
				out[k] = v
			}
		}
		return out
	}
	was, now := newest(old), newest(recs)
	var errs []error
	for k, v := range was {
		if n, ok := now[k]; !ok || appleCmp(n, v) < 0 {
			if n == "" {
				n = "none"
			}
			errs = append(errs, fmt.Errorf("newest %s release %s went back to %s", eco, v, n))
		}
	}
	if len(errs) > 0 {
		slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
		return fmt.Errorf("%w: %v", ErrRejected, errors.Join(errs...))
	}
	return nil
}

// appleCmp compares two versions that match appleVerRe; a missing part
// is 0.
func appleCmp(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range 3 {
		x, y := 0, 0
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
