package advisories

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/mod/module"
)

// The lists of new releases of the registries that have one: everything
// published, the same for everybody, so none learns what is installed. They
// say when a release that is installed was published.
const (
	DefaultPyPIURL     = "https://pypi.org/pypi"
	DefaultGoIndexURL  = "https://index.golang.org/index"
	DefaultRubyGemsURL = "https://rubygems.org/api/v1/timeframe_versions.json"

	publishedDir    = "published"
	publishedPrefix = "published-"
	cursorFile      = "cursor"
	goIndexPage     = 2000 // the most it gives at once
	// Requests per update. Go publishes some 60 pages a day and RubyGems
	// 57: an update every two hours catches up after days without one.
	maxGoPages  = 12 // of each part
	goParts     = 4
	goWindow    = 6 * time.Hour
	maxGemPages = 40
	// maxBehind is how far back a list is followed. What was published
	// before stays without a date.
	maxBehind        = 72 * time.Hour
	maxPublishedPage = 64 << 20
	maxPublishedDay  = 64 << 20 // one stored day, uncompressed
)

// PublishedEcosystems have a list of new releases.
var PublishedEcosystems = []string{"PyPI", "Go", "RubyGems"}

type publishedEntry struct {
	name, version string
	at            time.Time
}

// syncPublished adds to the copy what an ecosystem published since the last
// time. The first time it only notes where the list is: fetching the days
// before would be hundreds of requests.
func (u *Updater) syncPublished(ctx context.Context, eco string) (res Result) {
	res = Result{Name: publishedPrefix + eco, Mode: "incremental"}
	c := &counter{}
	defer func() {
		res.Bytes = c.n
		if res.Err != nil {
			res.Mode = "error"
		}
	}()
	dir := filepath.Join(filepath.Dir(u.dir), publishedDir, eco)
	if res.Err = os.MkdirAll(dir, 0o700); res.Err != nil {
		return res
	}
	now := u.Now().UTC()
	b, err := os.ReadFile(filepath.Join(dir, cursorFile))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		res.Err = err
		return res
	}
	err = nil // the first time
	cursor := strings.TrimSpace(string(b))
	var entries []publishedEntry
	if eco == "PyPI" {
		entries, cursor, err = u.pypiReleases(ctx, cursor, c)
	} else {
		since, perr := time.Parse(time.RFC3339Nano, cursor)
		switch {
		case perr != nil || since.After(now):
			cursor = now.Format(time.RFC3339Nano)
		default:
			if since.Before(now.Add(-maxBehind)) {
				since = now.Add(-maxBehind)
			}
			if eco == "Go" {
				entries, since, err = u.goReleases(ctx, since, now, c)
			} else {
				entries, since, err = u.gemReleases(ctx, since, now, c)
			}
			cursor = since.UTC().Format(time.RFC3339Nano)
		}
	}
	if err != nil {
		res.Err = err
		return res
	}
	entries = slices.DeleteFunc(entries, func(e publishedEntry) bool {
		return !plainField(e.name, 512) || !plainField(e.version, 256) || e.at.After(now.Add(futureSkew))
	})
	if res.Err = addPublished(dir, entries, now, u.PublishedDays); res.Err != nil {
		return res
	}
	// Last: were the entries not written, they are asked for again.
	if res.Err = writePublished(filepath.Join(dir, cursorFile), []byte(cursor+"\n")); res.Err != nil {
		return res
	}
	res.Records, res.RecordsChanged = len(entries), len(entries)
	if len(entries) == 0 {
		res.Mode = "unchanged"
	}
	return res
}

// plainField reports whether s can go in a line of the copy.
func plainField(s string, max int) bool {
	return s != "" && len(s) <= max && strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}) < 0
}

func (u *Updater) publishedPage(ctx context.Context, req func() (*http.Response, error), c *counter) ([]byte, error) {
	resp, err := req()
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(countingReader{resp.Body, c}, maxPublishedPage+1))
	if err == nil && len(b) > maxPublishedPage {
		err = fmt.Errorf("over the limit of %d bytes", maxPublishedPage)
	}
	return b, err
}

// goReleases reads Go's index, up to goWindow of it. Each page takes seconds
// and says where the next one starts, so the time is split into parts read at
// once.
func (u *Updater) goReleases(ctx context.Context, since, now time.Time, c *counter) ([]publishedEntry, time.Time, error) {
	end := now
	if end.Sub(since) > goWindow {
		end = since.Add(goWindow)
	}
	type part struct {
		entries []publishedEntry
		upTo    time.Time
		err     error
	}
	parts := make([]part, goParts)
	at := func(i int) time.Time { return since.Add(end.Sub(since) * time.Duration(i) / goParts) }
	var wg sync.WaitGroup
	for i := range parts {
		wg.Go(func() {
			p := &parts[i]
			p.entries, p.upTo, p.err = u.goPart(ctx, at(i), at(i+1), c)
		})
	}
	wg.Wait()
	var out []publishedEntry
	for i, p := range parts {
		if p.err != nil {
			return nil, since, p.err
		}
		out = append(out, p.entries...)
		if p.upTo.Before(at(i + 1)) {
			return out, p.upTo, nil // the next update goes on from here
		}
	}
	return out, end, nil
}

// goPart reads the index from since to end, or as far as maxGoPages go. A
// version that is a commit is left out: it has its date in it
// (PublishedDates.Of), and they are over half of the index.
func (u *Updater) goPart(ctx context.Context, since, end time.Time, c *counter) ([]publishedEntry, time.Time, error) {
	var out []publishedEntry
	for range maxGoPages {
		q := url.Values{"since": {since.UTC().Format(time.RFC3339Nano)}, "limit": {strconv.Itoa(goIndexPage)}}
		b, err := u.publishedPage(ctx, func() (*http.Response, error) { return u.get(ctx, u.GoIndexURL+"?"+q.Encode(), nil) }, c)
		if err != nil {
			return nil, since, err
		}
		dec, n, last := json.NewDecoder(bytes.NewReader(b)), 0, since
		for {
			var e struct {
				Path, Version string
				Timestamp     time.Time
			}
			if err := dec.Decode(&e); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return nil, since, err
			}
			n++
			if e.Timestamp.After(last) {
				last = e.Timestamp
			}
			if e.Timestamp.Before(end) && !module.IsPseudoVersion(e.Version) {
				out = append(out, publishedEntry{e.Path, e.Version, e.Timestamp})
			}
		}
		// A page of a single moment would come again.
		if n < goIndexPage || !last.Before(end) || !last.After(since) {
			return out, end, nil
		}
		since = last
	}
	return out, since, nil
}

func (u *Updater) gemReleases(ctx context.Context, since, now time.Time, c *counter) ([]publishedEntry, time.Time, error) {
	var out []publishedEntry
	last := since
	for page := 1; page <= maxGemPages; page++ {
		q := url.Values{"from": {since.UTC().Format(time.RFC3339)}, "to": {now.Format(time.RFC3339)}, "page": {strconv.Itoa(page)}}
		b, err := u.publishedPage(ctx, func() (*http.Response, error) { return u.get(ctx, u.RubyGemsURL+"?"+q.Encode(), nil) }, c)
		if err != nil {
			return nil, since, err
		}
		var es []struct {
			Name, Version string
			At            time.Time `json:"version_created_at"`
		}
		if err := json.Unmarshal(b, &es); err != nil {
			return nil, since, err
		}
		if len(es) == 0 {
			return out, now, nil
		}
		for _, e := range es {
			out = append(out, publishedEntry{e.Name, e.Version, e.At})
			if e.At.After(last) {
				last = e.At
			}
		}
	}
	return out, last, nil
}

// pypiReleases reads PyPI's changelog from a serial number.
func (u *Updater) pypiReleases(ctx context.Context, cursor string, c *counter) ([]publishedEntry, string, error) {
	call := func(method, params string) ([]byte, error) {
		body := []byte(`<?xml version="1.0"?><methodCall><methodName>` + method + `</methodName>` + params + `</methodCall>`)
		return u.publishedPage(ctx, func() (*http.Response, error) { return u.postAs(ctx, u.PyPIURL, "text/xml", body) }, c)
	}
	serial, err := strconv.ParseInt(cursor, 10, 64)
	if err != nil || serial <= 0 {
		b, err := call("changelog_last_serial", "")
		if err != nil {
			return nil, "", err
		}
		rows, err := parseXMLRPC(b)
		if err != nil {
			return nil, "", err
		}
		if len(rows) != 1 || len(rows[0]) != 1 {
			return nil, "", errors.New("no serial number")
		}
		if serial, err = strconv.ParseInt(rows[0][0], 10, 64); err != nil || serial <= 0 {
			return nil, "", errors.New("no serial number")
		}
		return nil, strconv.FormatInt(serial, 10), nil
	}
	b, err := call("changelog_since_serial", `<params><param><value><int>`+strconv.FormatInt(serial, 10)+`</int></value></param></params>`)
	if err != nil {
		return nil, "", err
	}
	rows, err := parseXMLRPC(b)
	if err != nil {
		return nil, "", err
	}
	var out []publishedEntry
	for _, r := range rows {
		// Name, version, time, action and serial.
		if len(r) != 5 {
			continue
		}
		if n, err := strconv.ParseInt(r[4], 10, 64); err == nil && n > serial {
			serial = n
		}
		at, err := strconv.ParseInt(r[2], 10, 64)
		if err == nil && r[3] == "new release" {
			out = append(out, publishedEntry{Normalize("PyPI", r[0]), r[1], time.Unix(at, 0)})
		}
	}
	return out, strconv.FormatInt(serial, 10), nil
}

// parseXMLRPC reads the answer of an XML-RPC call that is a value or a list
// of lists of values: a row each, with their text.
func parseXMLRPC(b []byte) ([][]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	var rows [][]string
	var row []string
	var text strings.Builder
	depth, leaf := 0, false
	for {
		t, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if row != nil {
				rows = append(rows, row)
			}
			return rows, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := t.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "fault":
				return nil, errors.New("the registry answered with an error")
			case "array":
				depth++
				leaf = false
				if depth == 2 {
					row = []string{}
				}
			case "value":
				leaf = true
				text.Reset()
			}
		case xml.CharData:
			if leaf {
				text.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "array":
				if depth == 2 {
					rows, row = append(rows, row), nil
				}
				depth--
			case "value":
				if leaf {
					row = append(row, strings.TrimSpace(text.String()))
				}
				leaf = false
			}
		}
	}
}

// The copy is a file per day of arrival, a line per release: its time, name
// and version. Days no longer needed are deleted whole.
func addPublished(dir string, entries []publishedEntry, now time.Time, days int) error {
	oldest := now.AddDate(0, 0, -days-1).Format(time.DateOnly)
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, f := range files {
		if d, ok := strings.CutSuffix(f.Name(), ".gz"); ok && d < oldest {
			if err := os.Remove(filepath.Join(dir, f.Name())); err != nil {
				return err
			}
		}
	}
	if len(entries) == 0 {
		return nil
	}
	path := filepath.Join(dir, now.Format(time.DateOnly)+".gz")
	// A gzip file may be several, one after another.
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	buf := bytes.NewBuffer(old)
	zw := gzip.NewWriter(buf)
	for _, e := range entries {
		fmt.Fprintf(zw, "%d %s %s\n", e.at.Unix(), e.name, e.version)
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return writePublished(path, buf.Bytes())
}

func writePublished(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// PublishedDates are the releases of the copy, by a hash of their name and
// version: a week of Go's are hundreds of thousands.
type PublishedDates struct {
	at map[uint64]int64
}

// ReadPublished reads what these ecosystems published since a moment. A copy
// that is missing or damaged only leaves releases without a date.
func ReadPublished(cache string, ecosystems []string, since time.Time) *PublishedDates {
	d := &PublishedDates{at: map[uint64]int64{}}
	for _, eco := range ecosystems {
		files, _ := filepath.Glob(filepath.Join(cache, publishedDir, eco, "*.gz"))
		for _, f := range files {
			d.read(f, eco, since.Unix())
		}
	}
	return d
}

func (d *PublishedDates) read(path, eco string, since int64) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return
	}
	sc := bufio.NewScanner(io.LimitReader(zr, maxPublishedDay))
	for sc.Scan() {
		s, rest, _ := strings.Cut(sc.Text(), " ")
		name, version, ok := strings.Cut(rest, " ")
		at, err := strconv.ParseInt(s, 10, 64)
		if !ok || err != nil || at < since {
			continue
		}
		k := publishedKey(eco, name, version)
		// The first time: a gem has a release per platform.
		if old, ok := d.at[k]; !ok || at < old {
			d.at[k] = at
		}
	}
}

func publishedKey(eco, name, version string) uint64 {
	h := fnv.New64a()
	for _, s := range []string{eco, Normalize(eco, name), strings.TrimPrefix(version, "v")} {
		io.WriteString(h, s)
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// Of is when a release was published, if it is known. A Go version that is a
// commit was published after it: a recent commit is a recent release.
func (d *PublishedDates) Of(eco, name, version string) (time.Time, bool) {
	if eco == "Go" {
		if at, err := module.PseudoVersionTime("v" + strings.TrimPrefix(version, "v")); err == nil {
			return at.UTC(), true
		}
	}
	at, ok := d.at[publishedKey(eco, name, version)]
	return time.Unix(at, 0).UTC(), ok
}
