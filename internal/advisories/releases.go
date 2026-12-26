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
	"time"

	"golang.org/x/mod/semver"
)

// Releases is HeedGuard's own list of releases: the latest one, and those
// withdrawn because they must not be used. It is a file of the Homebrew tap,
// one of the official sources. It is downloaded whole and compared here, so
// it never learns which version is installed.
const (
	Releases           = "HeedGuard"
	DefaultReleasesURL = "https://raw.githubusercontent.com/heedguard/homebrew-tap/main/releases.json"
	releasesSource     = "heedguard-releases"
	releasesFile       = "releases.json.gz"
	maxReleases        = 64 << 10
)

// ReleaseList is releases.json.
type ReleaseList struct {
	Kind          string `json:"kind"` // heedguard-releases
	SchemaVersion int    `json:"schema_version"`
	// Updated is when the file last changed: an older one than the copy is
	// refused.
	Updated time.Time `json:"updated"`
	// Latest is absent while no release is safe to install.
	Latest    string   `json:"latest,omitempty"`
	Withdrawn []string `json:"withdrawn"`
}

var releaseRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}(-[a-z]{1,10}\.(0|[1-9][0-9]{0,5}))?$`)

// IsRelease reports whether v is written as a release: "0.2.0" or
// "0.2.0-beta.1". A local build ("dev") is not.
func IsRelease(v string) bool { return releaseRe.MatchString(v) }

// Newer reports whether the release a comes after b.
func Newer(a, b string) bool {
	return IsRelease(a) && IsRelease(b) && semver.Compare("v"+a, "v"+b) > 0
}

// parseReleases reads releases.json. Anything out of place rejects all of
// it. old is the copy, nil before the first download: the latest release
// goes back only when the one before was withdrawn.
func parseReleases(body []byte, old *ReleaseList) (*ReleaseList, error) {
	reject := func(format string, args ...any) (*ReleaseList, error) {
		return nil, fmt.Errorf("%w: "+format, append([]any{ErrRejected}, args...)...)
	}
	var r ReleaseList
	if err := json.Unmarshal(body, &r); err != nil {
		return reject("%v", err)
	}
	if r.Kind != releasesSource || r.SchemaVersion != 1 {
		return reject("not a list of releases of version 1")
	}
	if r.Updated.IsZero() || r.Withdrawn == nil {
		return reject("no date or no withdrawn releases")
	}
	if r.Latest != "" && !IsRelease(r.Latest) {
		return reject("the latest release is not a version")
	}
	for _, v := range r.Withdrawn {
		if !IsRelease(v) {
			return reject("a withdrawn release is not a version")
		}
	}
	if r.Latest == "" && len(r.Withdrawn) == 0 {
		return reject("no releases")
	}
	if slices.Contains(r.Withdrawn, r.Latest) {
		return reject("the latest release is withdrawn")
	}
	if old != nil && old.Latest != "" && !slices.Contains(r.Withdrawn, old.Latest) && r.Latest != old.Latest && !Newer(r.Latest, old.Latest) {
		return reject("the latest release went back from %s to %q", old.Latest, r.Latest)
	}
	return &r, nil
}

// syncReleases downloads releases.json when its ETag changed.
func (u *Updater) syncReleases(ctx context.Context, wm watermark) (res Result) {
	res = Result{Name: releasesSource}
	c := &counter{}
	defer func() { res.Bytes = c.n }()
	fail := func(err error) Result {
		res.Mode, res.Err = "error", err
		if errors.Is(err, ErrRejected) {
			res.Mode = "rejected"
		}
		return res
	}
	dir := filepath.Join(u.dir, Releases)
	old, err := readReleases(dir)
	m, merr := readMeta(dir)
	have := err == nil && merr == nil
	hdr := map[string]string{}
	if have && m.ETag != "" {
		hdr["If-None-Match"] = m.ETag
	}
	resp, err := u.get(ctx, u.ReleasesURL, hdr)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && have {
		res.Mode, res.Records, res.NewestModified = "unchanged", m.Records, m.Newest
		return res
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("HTTP %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(countingReader{resp.Body, c}, maxReleases+1))
	if err != nil {
		return fail(err)
	}
	if len(body) > maxReleases {
		return fail(fmt.Errorf("%w: over the limit of %d bytes", ErrRejected, maxReleases))
	}
	r, err := parseReleases(body, old)
	if err != nil {
		return fail(err)
	}
	// One record, so that taking a release off the list is no loss of them.
	if err := u.checkIntegrity(res.Name, wm, r.Updated, 1); err != nil {
		return fail(err)
	}
	if err := writeGz(filepath.Join(dir, releasesFile), r); err != nil {
		return fail(err)
	}
	// An empty index: Lookup takes the ecosystem as downloaded.
	if err := writeGz(filepath.Join(dir, indexFile), map[string][]string{}); err != nil {
		return fail(err)
	}
	if err := writeMeta(dir, ecoMeta{ETag: resp.Header.Get("ETag"), Records: 1, Newest: r.Updated, Cursor: r.Updated}); err != nil {
		return fail(err)
	}
	res.Mode, res.Records, res.RecordsChanged, res.NewestModified = "full", 1, 1, r.Updated
	return res
}

func readReleases(dir string) (*ReleaseList, error) {
	var r ReleaseList
	if err := readGz(filepath.Join(dir, releasesFile), &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Releases returns HeedGuard's list of releases, or ErrNotDownloaded.
func (d *DB) Releases() (*ReleaseList, error) {
	r, err := readReleases(filepath.Join(d.dir, Releases))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotDownloaded
	}
	return r, err
}
