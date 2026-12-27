package advisories

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Homebrew is the ecosystem of Homebrew's own advisory file.
// OSV does not carry it: it is downloaded from formulae.brew.sh, never
// through `brew vulns`, which sends the formula list to the OSV API.
const (
	Homebrew           = "Homebrew"
	DefaultHomebrewURL = "https://formulae.brew.sh/api/advisories.json"
)

// Homebrew IDs are "BREW-<formula>-<upstream ID>", and formula names can
// carry "@" and "+" (ansible@12, libstdc++).
var brewIDRe = regexp.MustCompile(`^BREW-[A-Za-z0-9][A-Za-z0-9@+._:-]{0,200}$`)

// brewRecord is a Homebrew advisory: OSV, with the upstream advisories it
// was derived from in "upstream" instead of "aliases".
type brewRecord struct {
	Record
	Upstream []string `json:"upstream"`
}

// syncHomebrew downloads advisories.json when its ETag changed. The file is
// one JSON document: {"meta": {"count": N}, "advisories": {formula: [...]}}.
func (u *Updater) syncHomebrew(ctx context.Context, wm watermark) (res Result) {
	res = Result{Name: "homebrew"}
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

	dir := filepath.Join(u.dir, Homebrew)
	m, ok, err := prepareEco(dir, Homebrew)
	if err != nil {
		return fail(err)
	}
	// Asked for explicitly, the gzip encoding is not undone by net/http, so
	// the bytes counted are the ones on the network (20 MB, not 82 MB).
	hdr := map[string]string{"Accept-Encoding": "gzip"}
	if ok && m.ETag != "" {
		hdr["If-None-Match"] = m.ETag
	}
	resp, err := u.get(ctx, u.HomebrewURL, hdr)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && ok {
		ph.mark("download")
		res.Mode, res.Records, res.NewestModified, res.SHA256 = "unchanged", m.Records, m.Newest, wm.SHA256
		if err := u.checkIntegrity(res.Name, wm, m.Newest, m.Records); err != nil {
			return fail(err)
		}
		return res
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("homebrew advisories: HTTP %d", resp.StatusCode))
	}
	if resp.ContentLength > u.MaxHomebrew {
		return fail(fmt.Errorf("homebrew advisories: %d bytes, over the limit of %d", resp.ContentLength, u.MaxHomebrew))
	}
	if err := os.MkdirAll(u.dir, 0o700); err != nil {
		return fail(err)
	}
	tmp, err := os.CreateTemp(u.dir, ".homebrew-*.json")
	if err != nil {
		return fail(err)
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	sh := sha256.New()
	var body io.Reader = countingReader{resp.Body, c}
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(body)
		if err != nil {
			return fail(fmt.Errorf("homebrew advisories: %w", err))
		}
		defer zr.Close()
		body = zr
	}
	n, err := io.Copy(io.MultiWriter(tmp, sh), io.LimitReader(body, u.MaxHomebrew+1))
	if err != nil {
		return fail(err)
	}
	if n > u.MaxHomebrew {
		return fail(fmt.Errorf("homebrew advisories: over the limit of %d bytes", u.MaxHomebrew))
	}
	ph.mark("download")
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	recs, skipped, err := u.readHomebrew(tmp)
	ph.mark("parse")
	if err != nil {
		return fail(err)
	}
	var newest time.Time
	var atNewest []string
	for id, r := range recs {
		switch {
		case r.Modified.After(newest):
			newest, atNewest = r.Modified, []string{id}
		case r.Modified.Equal(newest):
			atNewest = append(atNewest, id)
		}
	}
	sort.Strings(atNewest)
	if laggingCopy(wm, m, ok, newest) {
		res.Mode, res.Records, res.NewestModified, res.SHA256 = "unchanged", m.Records, m.Newest, wm.SHA256
		return res
	}
	if err := u.checkIntegrity(res.Name, wm, newest, len(recs)); err != nil {
		return fail(err)
	}
	nm := ecoMeta{Cursor: newest, CursorIDs: atNewest, ETag: resp.Header.Get("ETag"), Records: len(recs), Newest: newest}
	os.RemoveAll(dir + newSuffix)
	if err := writeCopy(dir+newSuffix, Homebrew, recs, nm); err != nil {
		os.RemoveAll(dir + newSuffix)
		return fail(err)
	}
	if err := swapIn(dir); err != nil {
		return fail(err)
	}
	ph.mark("write")
	res.Mode, res.Records, res.RecordsSkipped = "full", len(recs), skipped
	res.RecordsChanged = changedSince(recs, m, ok)
	res.NewestModified, res.SHA256 = newest, hex.EncodeToString(sh.Sum(nil))
	return res
}

// changedSince counts the records modified after the previous copy's
// newest date: the news of this download. The first download is the
// baseline and counts every record.
func changedSince(recs map[string]*Record, m ecoMeta, had bool) int {
	if !had {
		return len(recs)
	}
	n := 0
	for _, r := range recs {
		if r.Modified.After(m.Newest) {
			n++
		}
	}
	return n
}

// readHomebrew decodes advisories.json one record at a time. A record that
// is invalid, dated in the future or filed under another formula is left
// out and counted; a document whose shape is wrong, or whose count does not
// match its records, fails whole.
func (u *Updater) readHomebrew(rd io.Reader) (map[string]*Record, int, error) {
	dec := json.NewDecoder(rd)
	bad := func(what string) error { return fmt.Errorf("homebrew advisories: %s", what) }
	expect := func(want json.Delim) error {
		t, err := dec.Token()
		if err != nil {
			return bad(err.Error())
		}
		if d, ok := t.(json.Delim); !ok || d != want {
			return bad(fmt.Sprintf("expected %q", want))
		}
		return nil
	}
	if err := expect('{'); err != nil {
		return nil, 0, err
	}
	now := u.Now()
	recs := map[string]*Record{}
	skipped, count, seen := 0, -1, 0
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, 0, bad(err.Error())
		}
		switch t {
		case "meta":
			var meta struct {
				Count *int `json:"count"`
			}
			if err := dec.Decode(&meta); err != nil || meta.Count == nil {
				return nil, 0, bad("meta without count")
			}
			count = *meta.Count
		case "advisories":
			if err := expect('{'); err != nil {
				return nil, 0, err
			}
			for dec.More() {
				t, err := dec.Token()
				if err != nil {
					return nil, 0, bad(err.Error())
				}
				formula, _ := t.(string)
				if err := expect('['); err != nil {
					return nil, 0, err
				}
				for dec.More() {
					seen++
					var br brewRecord
					if err := dec.Decode(&br); err != nil {
						return nil, 0, bad(err.Error())
					}
					r, ok := brewToRecord(&br, formula)
					if !ok || r.Modified.After(now.Add(futureSkew)) {
						skipped++
						continue
					}
					if _, dup := recs[r.ID]; dup {
						skipped++
						continue
					}
					recs[r.ID] = r
				}
				if err := expect(']'); err != nil {
					return nil, 0, err
				}
			}
			if err := expect('}'); err != nil {
				return nil, 0, err
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, 0, bad(err.Error())
			}
		}
	}
	if err := expect('}'); err != nil {
		return nil, 0, err
	}
	if count != seen {
		return nil, 0, fmt.Errorf("%w: homebrew advisories says %d records and has %d", ErrRejected, count, seen)
	}
	return recs, skipped, nil
}

// brewToRecord checks a Homebrew record and returns it as an OSV record,
// its upstream IDs as aliases (they name the same vulnerability: GHSA,
// CVE, PYSEC…), so it groups and meets KEV like any other.
func brewToRecord(br *brewRecord, formula string) (*Record, bool) {
	r := br.Record
	if !brewIDRe.MatchString(r.ID) {
		return nil, false
	}
	r.Aliases = append(slices.Clone(r.Aliases), br.Upstream...)
	sort.Strings(r.Aliases)
	r.Aliases = slices.Compact(r.Aliases)
	id := r.ID
	r.ID = "BREW-x" // validated above with its own rule
	err := r.validate()
	r.ID = id
	if err != nil || len(r.Affected) == 0 {
		return nil, false
	}
	for _, a := range r.Affected {
		if a.Package.Ecosystem != Homebrew || a.Package.Name != formula || strings.ContainsAny(a.Package.Name, "/ ") {
			return nil, false
		}
	}
	return &r, true
}
