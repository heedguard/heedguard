package advisories

// Alpine's security tracker: the CVEs of a release's packages, with
// the versions they affect. Its secdb, and so OSV, only lists fixed ones.
// The tracker compares each version of a package with NVD's ranges, so
// those versions are kept as they are, not a range.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// DefaultAlpineTrackerBase serves branch/3.22-main as JSON.
const DefaultAlpineTrackerBase = "https://security.alpinelinux.org"

// alpineEvery is how often it is downloaded: up to 60 MB, not compressed
// and without an ETag or a date (2026-12-21).
const alpineEvery = 24 * time.Hour

func (u *Updater) syncAlpineTracker(ctx context.Context, eco string, wm watermark) Result {
	branch := u.AlpineTrackerBase + "/branch/" + strings.TrimPrefix(eco, "Alpine CVE:v")
	total := 0
	return u.syncFeed(ctx, wm, feed{
		name: pendingSource(eco), eco: eco, max: u.MaxAlpineTracker, every: alpineEvery,
		url: branch + "-main", more: []string{branch + "-community"}, accept: "application/json",
		parse: func(body []byte, _ map[string]*Record) (map[string]*Record, int, error) {
			recs, n, skipped, err := parseAlpineTracker(eco, bytes.NewReader(body))
			total = n
			return recs, skipped, err
		},
		count:     func() int { return total },
		streamOld: true,
	})
}

type alpineItem struct {
	ID    string `json:"id"` // https://security.alpinelinux.org/vuln/CVE-2026-1
	CVSS3 struct {
		Vector string `json:"vector"`
	} `json:"cvss3"`
	State []struct {
		Fixed          bool   `json:"fixed"`
		PackageVersion string `json:"packageVersion"` // …/srcpkg/busybox/1.37.0-r12
		Repo           string `json:"repo"`           // 3.22-main
	} `json:"state"`
}

// parseAlpineTracker reads the repositories of a release, one JSON document
// after another. A release the tracker does not follow has no items: the
// copy is empty, and Lookup finds nothing in it.
func parseAlpineTracker(eco string, r io.Reader) (map[string]*Record, int, int, error) {
	rel := strings.TrimPrefix(eco, "Alpine CVE:v")
	recs := map[string]*Record{}
	total, skipped, docs := 0, 0, 0
	item := func(it *alpineItem) {
		total++
		rec := &Record{ID: it.ID[strings.LastIndexByte(it.ID, '/')+1:], Modified: time.Unix(0, 0)}
		if !cveRe.MatchString(rec.ID) {
			skipped++
			return
		}
		versions := map[string][]string{}
		for _, s := range it.State {
			if s.Fixed || (s.Repo != rel+"-main" && s.Repo != rel+"-community") {
				continue
			}
			p := strings.Split(s.PackageVersion, "/")
			if len(p) < 2 || !nameRe.MatchString(p[len(p)-2]) || !nameRe.MatchString(p[len(p)-1]) {
				skipped++
				return
			}
			versions[p[len(p)-2]] = append(versions[p[len(p)-2]], p[len(p)-1])
		}
		for n, vs := range versions {
			slices.Sort(vs)
			rec.Affected = append(rec.Affected, Affected{Package: Package{Ecosystem: eco, Name: n}, Versions: slices.Compact(vs)})
		}
		if len(rec.Affected) == 0 {
			return
		}
		slices.SortFunc(rec.Affected, func(a, b Affected) int { return strings.Compare(a.Package.Name, b.Package.Name) })
		rec.addCVSS(it.CVSS3.Vector)
		if rec.validate() != nil {
			skipped++
			return
		}
		if recs[rec.ID] == nil {
			recs[rec.ID] = rec
		} // else the item is in both repositories, with the same states
	}
	dec := json.NewDecoder(r)
	for {
		err := eachItem(dec, item)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, 0, 0, fmt.Errorf("the tracker's answer: %w", err)
		}
		docs++
	}
	if docs != 2 {
		return nil, 0, 0, fmt.Errorf("%w: %d documents", ErrRejected, docs)
	}
	return recs, total, skipped, nil
}

// eachItem reads one {"items": […]} without keeping the items; io.EOF when
// there is no other document.
func eachItem(dec *json.Decoder, f func(*alpineItem)) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	bad := func(err error) error {
		if err == nil || errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	if t != json.Delim('{') {
		return errors.New("not an object")
	}
	seen := false
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return bad(err)
		}
		if k != "items" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return bad(err)
			}
			continue
		}
		seen = true
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return errors.New("items is not a list")
		}
		for dec.More() {
			var it alpineItem
			if err := dec.Decode(&it); err != nil {
				return bad(err)
			}
			f(&it)
		}
		if _, err := dec.Token(); err != nil {
			return bad(err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return bad(err)
	}
	if !seen {
		return errors.New("no items")
	}
	return nil
}
