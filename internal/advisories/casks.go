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
	"sort"
	"strings"
	"time"
)

// HomebrewCasks is the latest version of every Homebrew cask, from
// formulae.brew.sh/api/cask.json. It is not an advisory source:
// casks and apps have none, and what it gives is which ones are outdated.
// It is downloaded whole, so nothing of the inventory leaves
// the machine, and kept apart from the advisories as a token → version map.
const (
	HomebrewCasks          = "Homebrew-casks"
	DefaultHomebrewCaskURL = "https://formulae.brew.sh/api/cask.json"
	casksFile              = "casks.json.gz"
)

// Cask is what the engine keeps of one cask.
type Cask struct {
	Version     string `json:"version"`
	AutoUpdates bool   `json:"auto_updates,omitempty"`
	// Apps are the .app bundles the cask installs, by file name.
	Apps []string `json:"apps,omitempty"`
	// IDs are the reverse-DNS names in the cask's artifacts (what it
	// quits, removes and trashes), lower case: an app not installed with
	// brew is taken for the cask's only if its bundle ID is among them.
	IDs []string `json:"ids,omitempty"`
	// Variations are versions for a macOS release and architecture other
	// than the main one: "arm64_tahoe", "sonoma".
	Variations map[string]string `json:"variations,omitempty"`
}

var (
	caskTokenRe = regexp.MustCompile(`^[a-z0-9][a-z0-9@._+-]{0,99}$`)
	caskVerRe   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.,_+:-]{0,127}$`)
	caskAppRe   = regexp.MustCompile(`^[^/\x00-\x1f]{1,128}\.app$`)
	caskVarRe   = regexp.MustCompile(`^(arm64_)?[a-z_]{2,20}$`)
	caskIDRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*(\.[a-z0-9-]+)+$`)
	caskSplitRe = regexp.MustCompile(`[^A-Za-z0-9.-]+`)
)

// Companions of the cask versions: they are downloaded when casks or apps
// were inventoried.
func init() {
	Companions["Homebrew-cask"] = []string{HomebrewCasks}
	Companions["macOS-app"] = []string{HomebrewCasks}
}

// parseCasks reads cask.json. A cask whose fields do not fit is skipped;
// a list with no casks, or under half of the copy's, is rejected.
func parseCasks(body []byte, old int) (map[string]Cask, int, error) {
	var raw []struct {
		Token       string                       `json:"token"`
		Version     string                       `json:"version"`
		AutoUpdates *bool                        `json:"auto_updates"`
		Artifacts   []map[string]json.RawMessage `json:"artifacts"`
		Variations  map[string]struct {
			Version *string `json:"version"`
		} `json:"variations"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrRejected, err)
	}
	out := map[string]Cask{}
	skipped := 0
	for _, r := range raw {
		if !caskTokenRe.MatchString(r.Token) || !caskVerRe.MatchString(r.Version) {
			skipped++
			continue
		}
		if _, dup := out[r.Token]; dup {
			skipped++
			continue
		}
		c := Cask{Version: r.Version, AutoUpdates: r.AutoUpdates != nil && *r.AutoUpdates}
		for _, a := range r.Artifacts {
			var app []json.RawMessage
			if json.Unmarshal(a["app"], &app) != nil || len(app) == 0 {
				continue
			}
			var name string
			if json.Unmarshal(app[0], &name) == nil && caskAppRe.MatchString(name) {
				c.Apps = append(c.Apps, name)
			}
		}
		if len(c.Apps) > 0 {
			b, _ := json.Marshal(r.Artifacts)
			seen := map[string]bool{}
			for _, t := range caskSplitRe.Split(string(b), -1) {
				t = strings.ToLower(t)
				if len(t) <= 128 && caskIDRe.MatchString(t) && !seen[t] {
					seen[t] = true
					c.IDs = append(c.IDs, t)
				}
			}
			sort.Strings(c.IDs)
		}
		for k, v := range r.Variations {
			if v.Version != nil && caskVarRe.MatchString(k) && caskVerRe.MatchString(*v.Version) {
				if c.Variations == nil {
					c.Variations = map[string]string{}
				}
				c.Variations[k] = *v.Version
			}
		}
		out[r.Token] = c
	}
	if len(out) == 0 || len(out) < old/2 {
		return nil, skipped, fmt.Errorf("%w: %d casks, the copy has %d", ErrRejected, len(out), old)
	}
	return out, skipped, nil
}

// syncCasks downloads cask.json when its ETag changed.
func (u *Updater) syncCasks(ctx context.Context, wm watermark) (res Result) {
	res = Result{Name: "homebrew-casks"}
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
	dir := filepath.Join(u.dir, HomebrewCasks)
	m, err := readMeta(dir)
	ok := err == nil
	if ok {
		if _, err := os.Stat(filepath.Join(dir, casksFile)); err != nil {
			ok = false
		}
	}
	hdr := map[string]string{}
	if ok && m.ETag != "" {
		hdr["If-None-Match"] = m.ETag
	}
	resp, err := u.get(ctx, u.HomebrewCaskURL, hdr)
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
		return fail(fmt.Errorf("homebrew-casks: HTTP %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(countingReader{resp.Body, c}, u.MaxHomebrewCasks+1))
	if err != nil {
		return fail(err)
	}
	if int64(len(body)) > u.MaxHomebrewCasks {
		return fail(fmt.Errorf("homebrew-casks: over the limit of %d bytes", u.MaxHomebrewCasks))
	}
	ph.mark("download")
	old := 0
	if ok {
		old = m.Records
	}
	casks, skipped, err := parseCasks(body, max(old, wm.Records))
	if err != nil {
		return fail(fmt.Errorf("homebrew-casks: %w", err))
	}
	ph.mark("parse")
	// The file's own date, else now; it never goes back (laggingCopy).
	newest := u.Now().UTC().Truncate(time.Second)
	if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil && !t.After(newest) {
		newest = t.UTC()
	}
	if laggingCopy(wm, m, ok, newest) {
		res.Mode, res.Records, res.NewestModified = "unchanged", m.Records, m.Newest
		return res
	}
	if err := u.checkIntegrity(res.Name, wm, newest, len(casks)); err != nil {
		return fail(err)
	}
	if err := writeGz(filepath.Join(dir, casksFile), casks); err != nil {
		return fail(err)
	}
	// An empty index: Lookup takes the ecosystem as downloaded.
	if err := writeGz(filepath.Join(dir, indexFile), map[string][]string{}); err != nil {
		return fail(err)
	}
	if err := writeMeta(dir, ecoMeta{ETag: resp.Header.Get("ETag"), Records: len(casks), Newest: newest, Cursor: newest}); err != nil {
		return fail(err)
	}
	ph.mark("write")
	res.Mode, res.Records, res.RecordsChanged, res.RecordsSkipped, res.NewestModified = "full", len(casks), len(casks), skipped, newest
	return res
}

// Casks returns the latest version of every cask, or ErrNotDownloaded.
func (d *DB) Casks() (map[string]Cask, error) {
	out := map[string]Cask{}
	err := readGz(filepath.Join(d.dir, HomebrewCasks, casksFile), &out)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotDownloaded
	}
	return out, err
}

// Brings reports whether the cask names an app's bundle ID: as one of its
// IDs, or followed by one more part ("com.google.chrome.plist").
func (c Cask) Brings(bundleID string) bool {
	id := strings.ToLower(bundleID)
	for i := sort.SearchStrings(c.IDs, id); i < len(c.IDs) && strings.HasPrefix(c.IDs[i], id); i++ {
		rest, ok := strings.CutPrefix(c.IDs[i], id)
		if ok && (rest == "" || (rest[0] == '.' && !strings.Contains(rest[1:], "."))) {
			return true
		}
	}
	return false
}

// macOSNames are Homebrew's names of the macOS releases, for variations.
var macOSNames = map[int]string{27: "golden_gate", 26: "tahoe", 15: "sequoia", 14: "sonoma", 13: "ventura", 12: "monterey", 11: "big_sur"}

// Latest is the cask's version for a macOS major release and an
// architecture (Go's: arm64, amd64), as Homebrew picks it: the variation
// named after both, else the main version.
func (c Cask) Latest(macOSMajor int, arch string) string {
	name, ok := macOSNames[macOSMajor]
	if !ok {
		return c.Version
	}
	if arch == "arm64" {
		name = "arm64_" + name
	}
	if v, ok := c.Variations[name]; ok {
		return v
	}
	return c.Version
}
