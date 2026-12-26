package advisories

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Ecosystems are the OSV ecosystems this build downloads. The name goes into
// URLs and paths, so nothing else is accepted.
var Ecosystems = []string{"npm", "PyPI", "Go", "crates.io", "RubyGems", "VSCode"}

// Known lists every ecosystem this build has advisories for: the OSV ones
// and Homebrew's own file.
func Known() []string {
	return append(slices.Clone(Ecosystems), Homebrew, Node, CPython, MacOS, Safari, VSMarketplace, HomebrewCasks, EOLNode, EOLPython, EOLGo, Releases)
}

func knownEcosystem(eco string) bool { return IsKnown(eco) }

// IsKnown says whether this build has advisories for eco: one of Known(),
// or a release of a distribution (Debian:13), or a copy of the CVEs without
// a fix of one.
func IsKnown(eco string) bool {
	_, distro := DistroRelease(eco)
	_, ubuntu := UbuntuRelease(eco)
	return distro || ubuntu || isPending(eco) || slices.Contains(Known(), eco)
}

var (
	errTooFarBehind = errors.New("change index longer than the limit: full download needed")
	// ErrRejected marks an update discarded by the integrity checks of
	// checkIntegrity. The previous copy is kept.
	ErrRejected = errors.New("integrity check failed: update discarded")
	// errStaleIndex is a change index older than what was already seen:
	// a cache that has not caught up yet, not a rollback. Nothing
	// is fetched or written, and the next run tries again.
	errStaleIndex = errors.New("change index older than the copy")
)

// Result is what one source's update did; it becomes one entry of the
// update line in the activity log.
type Result struct {
	Name           string
	Mode           string // full, incremental, unchanged, stale_index, rejected, error
	RecordsChanged int
	Records        int
	RecordsSkipped int // invalid or dated in the future, left out
	Bytes          int64
	NewestModified time.Time
	SHA256         string
	Err            error
	// Phases is how long each phase took (change_index, fetch, download,
	// parse, read, write), for the log.
	Phases map[string]time.Duration
	// Changed lists the IDs an incremental update added or changed, for
	// the match line of the log. A full download leaves it empty: it is
	// the baseline, not news.
	Changed []string
}

// syncEcosystem brings one ecosystem's copy up to date. wm is the watermark
// in state.json, which the result must not go below.
func (u *Updater) syncEcosystem(ctx context.Context, eco string, wm watermark) (res Result) {
	res = Result{Name: "osv-" + eco}
	dir := filepath.Join(u.dir, ecoDir(eco))
	c := &counter{}
	ph := newPhases()
	defer func() { res.Bytes, res.Phases = c.n, ph.d }()

	m, ok, err := prepareEco(dir, eco)
	if err == nil {
		if strings.HasPrefix(eco, "Debian:") && !m.Urgency {
			ok = false // written before the urgencies were kept
		}
		if slices.Contains(githubReviewed, eco) && !m.Malware {
			ok = false // written before the malware mark was kept
		}
		if ok {
			res.Mode = "incremental"
			err = u.incremental(ctx, dir, eco, m, wm, c, ph, &res)
			if errors.Is(err, errTooFarBehind) {
				ok = false
			}
		}
		if !ok {
			res = Result{Name: res.Name, Mode: "full"}
			err = u.full(ctx, dir, eco, wm, c, ph, &res)
		}
	}
	if err != nil {
		res.Mode, res.Err = "error", err
		if errors.Is(err, ErrRejected) {
			res.Mode = "rejected"
		}
	}
	return res
}

// full downloads <eco>/all.zip, validates it and replaces the copy.
func (u *Updater) full(ctx context.Context, dir, eco string, wm watermark, c *counter, ph *phases, res *Result) error {
	resp, err := u.get(ctx, u.OSVBase+"/"+osvSegment(eco)+"/all.zip", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s/all.zip: HTTP %d", eco, resp.StatusCode)
	}
	if resp.ContentLength > u.MaxZip {
		return fmt.Errorf("%s/all.zip: %d bytes, over the limit of %d", eco, resp.ContentLength, u.MaxZip)
	}
	tmp, err := os.CreateTemp(u.dir, "."+ecoDir(eco)+"-all-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	md, sh := md5.New(), sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, md, sh), io.LimitReader(countingReader{resp.Body, c}, u.MaxZip+1))
	if err != nil {
		return err
	}
	if n > u.MaxZip {
		return fmt.Errorf("%s/all.zip: over the limit of %d bytes", eco, u.MaxZip)
	}
	if want := googMD5(resp.Header); want != "" && want != base64.StdEncoding.EncodeToString(md.Sum(nil)) {
		return fmt.Errorf("%s/all.zip: MD5 does not match", eco)
	}

	ph.mark("download")

	// The copy is written shard by shard into <eco>.new, so only one
	// shard's records are in memory at a time. It is swapped in
	// only after the integrity checks.
	tmpDir := dir + newSuffix
	os.RemoveAll(tmpDir)
	sum, err := u.writeZip(tmp, n, eco, tmpDir)
	ph.mark("parse_write")
	if err != nil {
		os.RemoveAll(tmpDir)
		return err
	}
	if err := u.checkIntegrity(res.Name, wm, sum.newest, sum.records); err != nil {
		os.RemoveAll(tmpDir)
		return err
	}
	m := ecoMeta{Cursor: sum.newest, CursorIDs: sum.atNewest, Records: sum.records, Newest: sum.newest, Urgency: true, Malware: true}
	if err := writeMeta(tmpDir, m); err != nil {
		return err
	}
	if err := swapIn(dir); err != nil {
		return err
	}
	ph.mark("write")
	res.RecordsChanged, res.Records, res.RecordsSkipped = sum.records, sum.records, sum.skipped
	res.NewestModified, res.SHA256 = sum.newest, hex.EncodeToString(sh.Sum(nil))
	return nil
}

// dumpSummary is what writeZip learnt about a dump.
type dumpSummary struct {
	records, skipped int
	newest           time.Time
	atNewest         []string // IDs modified at newest, sorted
}

// writeZip validates every entry of a dump and writes its records into dir
// as shards and an index, one shard at a time. Invalid records and records
// dated in the future are left out and counted; an entry that is not a
// record file, or limits passed, fail the whole dump.
func (u *Updater) writeZip(f io.ReaderAt, size int64, eco, dir string) (dumpSummary, error) {
	var sum dumpSummary
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return sum, fmt.Errorf("%s/all.zip: %w", eco, err)
	}
	var total uint64
	byShard := make([][]*zip.File, shards)
	for _, e := range zr.File {
		id, ok := strings.CutSuffix(e.Name, ".json")
		if !ok || !idRe.MatchString(id) {
			return sum, fmt.Errorf("%s/all.zip: unexpected entry %q", eco, e.Name)
		}
		if e.UncompressedSize64 > uint64(u.MaxRecord) {
			return sum, fmt.Errorf("%s/all.zip: entry %q over %d bytes", eco, e.Name, u.MaxRecord)
		}
		total += e.UncompressedSize64
		if total > uint64(u.MaxUnzipped) {
			return sum, fmt.Errorf("%s/all.zip: over %d bytes uncompressed", eco, u.MaxUnzipped)
		}
		byShard[shardOf(id)] = append(byShard[shardOf(id)], e)
	}
	now := u.Now()
	idx := map[string][]string{}
	for s, files := range byShard {
		recs := make(map[string]*Record, len(files))
		for _, e := range files {
			rc, err := e.Open()
			if err != nil {
				return sum, err
			}
			// The declared size can lie: the reader is limited as well.
			r, err := parseRecord(io.LimitReader(rc, u.MaxRecord))
			rc.Close()
			switch {
			case errors.Is(err, errInvalid):
				sum.skipped++
				continue
			case err != nil:
				return sum, err
			case r.ID != strings.TrimSuffix(e.Name, ".json"):
				sum.skipped++
				continue
			case r.Modified.After(now.Add(futureSkew)):
				sum.skipped++ // trusting it would block every later update
				continue
			}
			if _, distro := DistroRelease(eco); distro && len(r.packages(eco)) == 0 {
				// Another release of the distribution: not kept, but it
				// counts for the cursor, so it is not fetched again.
				switch {
				case r.Modified.After(sum.newest):
					sum.newest, sum.atNewest = r.Modified, []string{r.ID}
				case r.Modified.Equal(sum.newest):
					sum.atNewest = append(sum.atNewest, r.ID)
				}
				continue
			}
			recs[r.ID] = r
		}
		for id, r := range recs {
			switch {
			case r.Modified.After(sum.newest):
				sum.newest, sum.atNewest = r.Modified, []string{id}
			case r.Modified.Equal(sum.newest):
				sum.atNewest = append(sum.atNewest, id)
			}
			for _, p := range r.packages(eco) {
				idx[p] = append(idx[p], id)
			}
		}
		sum.records += len(recs)
		if len(recs) == 0 {
			continue // readShard takes a missing shard as empty
		}
		if err := writeGz(shardPath(dir, s), recs); err != nil {
			return sum, err
		}
	}
	sort.Strings(sum.atNewest)
	for k := range idx {
		sort.Strings(idx[k])
		idx[k] = slices.Compact(idx[k])
	}
	return sum, writeGz(filepath.Join(dir, indexFile), idx)
}

// incremental reads the change index down to the cursor and fetches only
// the records listed above it.
func (u *Updater) incremental(ctx context.Context, dir, eco string, m ecoMeta, wm watermark, c *counter, ph *phases, res *Result) error {
	ch, err := u.changedIDs(ctx, eco, m, c, nil)
	ph.mark("change_index")
	if errors.Is(err, errStaleIndex) {
		// The copy, its cursor and its ETag stay as they are.
		res.Mode, res.Records, res.NewestModified, res.SHA256 = "stale_index", m.Records, m.Newest, wm.SHA256
		return nil
	}
	if err != nil {
		return err
	}
	res.RecordsSkipped = ch.skipped
	if len(ch.ids) == 0 {
		res.Mode, res.Records, res.NewestModified, res.SHA256 = "unchanged", m.Records, m.Newest, wm.SHA256
		if err := u.checkIntegrity(res.Name, wm, m.Newest, m.Records); err != nil {
			return err
		}
		m.ETag = ch.etag
		m.Cursor, m.CursorIDs = advanceCursor(m, ch)
		return writeMeta(dir, m)
	}

	_, distro := DistroRelease(eco)
	if distro && len(ch.ids) > maxDistroFetch {
		return errTooFarBehind
	}
	fetched, bodies, skipped, err := u.fetchRecords(ctx, eco, ch.ids, c)
	ph.mark("fetch")
	if err != nil {
		return err
	}
	res.RecordsSkipped += skipped
	// A record of the distribution that does not affect this release is
	// left out, and taken out of the copy when it was there: it no longer
	// applies to it.
	var gone map[string]bool
	if distro {
		kept, keptBodies := fetched[:0], bodies[:0]
		gone = map[string]bool{}
		for i, r := range fetched {
			if len(r.packages(eco)) == 0 {
				gone[r.ID] = true
				continue
			}
			kept, keptBodies = append(kept, r), append(keptBodies, bodies[i])
		}
		fetched, bodies = kept, keptBodies
	}

	// Everything is computed and checked before anything is written. The
	// touched shards are read one at a time and kept as raw JSON: decoding
	// them all at once took more than the memory budget.
	idx := map[string][]string{}
	if err := readGz(filepath.Join(dir, indexFile), &idx); err != nil {
		return err
	}
	byShard := map[int][]*Record{}
	added, newest := 0, m.Newest
	for _, r := range fetched {
		byShard[shardOf(r.ID)] = append(byShard[shardOf(r.ID)], r)
		if r.Modified.After(newest) {
			newest = r.Modified
		}
	}
	goneByShard := map[int][]string{}
	for id := range gone {
		goneByShard[shardOf(id)] = append(goneByShard[shardOf(id)], id)
	}
	var removed []string
	for s, ids := range goneByShard {
		sh, err := readRawShard(dir, s)
		if err != nil {
			return err
		}
		for _, id := range ids {
			raw, ok := sh[id]
			if !ok {
				continue
			}
			var old Record
			if err := json.Unmarshal(raw, &old); err != nil {
				return fmt.Errorf("shard %02d: %s: %w", s, id, err)
			}
			for _, p := range old.packages(eco) {
				if idx[p] = removeSorted(idx[p], id); len(idx[p]) == 0 {
					delete(idx, p)
				}
			}
			removed = append(removed, id)
		}
	}
	for s, recs := range byShard {
		sh, err := readRawShard(dir, s)
		if err != nil {
			return err
		}
		for _, r := range recs {
			if raw, ok := sh[r.ID]; ok {
				var old Record
				if err := json.Unmarshal(raw, &old); err != nil {
					return fmt.Errorf("shard %02d: %s: %w", s, r.ID, err)
				}
				for _, p := range old.packages(eco) {
					if idx[p] = removeSorted(idx[p], r.ID); len(idx[p]) == 0 {
						delete(idx, p)
					}
				}
			} else {
				added++
			}
			for _, p := range r.packages(eco) {
				idx[p] = insertSorted(idx[p], r.ID)
			}
		}
	}
	total := m.Records + added - len(removed)
	ph.mark("read")
	if err := u.checkIntegrity(res.Name, wm, newest, total); err != nil {
		return err
	}

	pending := make([]string, 0, len(fetched)+len(removed))
	for _, r := range fetched {
		pending = append(pending, r.ID)
	}
	pending = append(pending, removed...)
	m.Pending = pending
	if err := writeMeta(dir, m); err != nil {
		return err
	}
	touched := map[int]bool{}
	for s := range byShard {
		touched[s] = true
	}
	for _, id := range removed {
		touched[shardOf(id)] = true
	}
	for s := range touched {
		sh, err := readRawShard(dir, s)
		if err != nil {
			return err
		}
		for _, id := range removed {
			if shardOf(id) == s {
				delete(sh, id)
			}
		}
		for _, r := range byShard[s] {
			raw, err := json.Marshal(r)
			if err != nil {
				return err
			}
			sh[r.ID] = raw
		}
		if err := writeGz(shardPath(dir, s), sh); err != nil {
			return err
		}
	}
	if err := writeGz(filepath.Join(dir, indexFile), idx); err != nil {
		return err
	}
	m.Cursor, m.CursorIDs = advanceCursor(m, ch)
	m.ETag, m.Records, m.Newest, m.Pending = ch.etag, total, newest, nil
	if err := writeMeta(dir, m); err != nil {
		return err
	}
	ph.mark("write")
	h := sha256.New()
	for _, b := range bodies {
		h.Write(b)
	}
	res.RecordsChanged, res.Records, res.NewestModified, res.SHA256 = len(fetched), total, newest, hex.EncodeToString(h.Sum(nil))
	res.Changed = pending
	return nil
}

type changes struct {
	ids     []string  // IDs to fetch, newest first
	top     time.Time // newest time listed, not in the future
	topIDs  []string  // IDs listed at top
	etag    string
	skipped int // lines dated in the future
}

func advanceCursor(m ecoMeta, ch changes) (time.Time, []string) {
	switch {
	case ch.top.IsZero() || ch.top.Before(m.Cursor):
		return m.Cursor, m.CursorIDs
	case ch.top.Equal(m.Cursor):
		ids := slices.Clone(m.CursorIDs)
		for _, id := range ch.topIDs {
			ids = insertSorted(ids, id)
		}
		return m.Cursor, ids
	default:
		ids := slices.Clone(ch.topIDs)
		sort.Strings(ids)
		return ch.top, slices.Compact(ids)
	}
}

// changedIDs reads modified_id.csv ("<RFC 3339 time>,<ID>" per line, newest
// first) from the top in chunks, down to the cursor. The first request is
// conditional: an unchanged index costs one 304. keep, when not nil, picks
// the IDs to fetch; without a cursor the index is read in one request.
func (u *Updater) changedIDs(ctx context.Context, eco string, m ecoMeta, c *counter, keep func(string) bool) (changes, error) {
	chunk := u.CSVChunk
	if m.Cursor.IsZero() {
		chunk = u.MaxCSV
	}
	var ch changes
	seen := map[string]bool{}
	for _, id := range m.CursorIDs {
		seen[id] = true
	}
	limit := u.Now().Add(futureSkew)
	// A query of its own skips the bucket's edge cache, which ignores
	// Cache-Control in the request and was seen serving an index 15 hours
	// old. It is the same for every chunk of one read.
	url := u.OSVBase + "/" + osvSegment(eco) + "/modified_id.csv?nocache=" + strconv.FormatInt(time.Now().UnixNano(), 36)
	var carry []byte
	first := true
	for off := int64(0); ; off += chunk {
		if off >= u.MaxCSV {
			return ch, errTooFarBehind
		}
		hdr := map[string]string{"Range": fmt.Sprintf("bytes=%d-%d", off, off+chunk-1)}
		if off == 0 && m.ETag != "" {
			hdr["If-None-Match"] = m.ETag
		}
		resp, err := u.get(ctx, url, hdr)
		if err != nil {
			return ch, err
		}
		if resp.StatusCode == http.StatusNotModified {
			resp.Body.Close()
			ch.etag = m.ETag
			return ch, nil
		}
		etag := resp.Header.Get("ETag")
		if off == 0 {
			ch.etag = etag
		} else if etag != ch.etag {
			resp.Body.Close()
			return ch, fmt.Errorf("%s/modified_id.csv changed while it was read", eco)
		}
		body, err := io.ReadAll(io.LimitReader(countingReader{resp.Body, c}, chunk+1))
		resp.Body.Close()
		if err != nil {
			return ch, err
		}
		if resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
			body = nil
		} else if resp.StatusCode != http.StatusPartialContent || int64(len(body)) > chunk {
			return ch, fmt.Errorf("%s/modified_id.csv: HTTP %d", eco, resp.StatusCode)
		}
		eof := int64(len(body)) < chunk
		buf := append(carry, body...)
		var lines []byte
		if eof {
			lines, carry = buf, nil
		} else if last := bytes.LastIndexByte(buf, '\n'); last < 0 {
			carry = buf
			continue
		} else {
			lines, carry = buf[:last], slices.Clone(buf[last+1:])
		}
		sc := bufio.NewScanner(bytes.NewReader(lines))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			ts, id, ok := strings.Cut(line, ",")
			if !ok {
				return ch, fmt.Errorf("%s/modified_id.csv: bad line %q", eco, line)
			}
			t, err := time.Parse(time.RFC3339Nano, ts)
			if err != nil {
				return ch, fmt.Errorf("%s/modified_id.csv: bad time %q", eco, ts)
			}
			if !idRe.MatchString(id) {
				return ch, fmt.Errorf("%s/modified_id.csv: bad ID %q", eco, id)
			}
			if t.After(limit) {
				ch.skipped++ // never moves the cursor into the future
				continue
			}
			if first {
				first = false
				// The newest entry can never be older than the cursor: the
				// index comes from a cache that has not caught up. It
				// brings nothing, so nothing is taken from it; a
				// copy that stays behind shows as stale advisories.
				if t.Before(m.Cursor) {
					return ch, fmt.Errorf("%w: osv-%s change index ends at %s, before %s already seen",
						errStaleIndex, eco, t.Format(time.RFC3339), m.Cursor.Format(time.RFC3339))
				}
			}
			if t.Before(m.Cursor) {
				return ch, nil
			}
			switch {
			case t.After(ch.top):
				ch.top, ch.topIDs = t, []string{id}
			case t.Equal(ch.top):
				ch.topIDs = append(ch.topIDs, id)
			}
			if t.Equal(m.Cursor) && seen[id] {
				continue
			}
			if keep != nil && !keep(id) {
				continue
			}
			if !slices.Contains(ch.ids, id) {
				ch.ids = append(ch.ids, id)
			}
		}
		if eof {
			return ch, nil
		}
	}
}

// fetchRecords downloads single records in parallel. A record listed but
// gone (404) keeps the copy already held: an advisory that disappears never
// turns a finding into "resolved".
func (u *Updater) fetchRecords(ctx context.Context, eco string, ids []string, c *counter) ([]*Record, [][]byte, int, error) {
	type res struct {
		r       *Record
		body    []byte
		skipped bool
		err     error
	}
	out := make([]res, len(ids))
	var wg sync.WaitGroup
	sem := make(chan struct{}, fetchWorkers)
	for i, id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			r, body, err := u.fetchRecord(ctx, eco, id, c)
			out[i] = res{r, body, errors.Is(err, errInvalid) || errors.Is(err, errFuture), err}
		}()
	}
	wg.Wait()
	var recs []*Record
	var bodies [][]byte
	skipped := 0
	for _, x := range out {
		switch {
		case x.skipped:
			skipped++
		case x.err != nil:
			return nil, nil, 0, x.err
		case x.r != nil:
			recs = append(recs, x.r)
			bodies = append(bodies, x.body)
		}
	}
	return recs, bodies, skipped, nil
}

var errFuture = errors.New("record dated in the future")

func (u *Updater) fetchRecord(ctx context.Context, eco, id string, c *counter) (*Record, []byte, error) {
	resp, err := u.get(ctx, u.OSVBase+"/"+osvSegment(eco)+"/"+id+".json", nil)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("%s/%s.json: HTTP %d", eco, id, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(countingReader{resp.Body, c}, u.MaxRecord+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(body)) > u.MaxRecord {
		return nil, nil, fmt.Errorf("%s/%s.json: over %d bytes", eco, id, u.MaxRecord)
	}
	if want := googMD5(resp.Header); want != "" {
		if sum := md5.Sum(body); want != base64.StdEncoding.EncodeToString(sum[:]) {
			return nil, nil, fmt.Errorf("%s/%s.json: MD5 does not match", eco, id)
		}
	}
	var r *Record
	if eco == cpythonGit {
		r, err = parseCPython(body)
	} else {
		r, err = parseRecord(bytes.NewReader(body))
	}
	if err != nil {
		return nil, nil, err
	}
	if r.ID != id {
		return nil, nil, fmt.Errorf("%w: %s.json holds %q", errInvalid, id, r.ID)
	}
	if r.Modified.After(u.Now().Add(futureSkew)) {
		return nil, nil, errFuture
	}
	return r, body, nil
}

// googMD5 reads the MD5 that Google Cloud Storage sends in X-Goog-Hash.
func googMD5(h http.Header) string {
	for _, v := range h.Values("X-Goog-Hash") {
		for _, part := range strings.Split(v, ",") {
			if s, ok := strings.CutPrefix(strings.TrimSpace(part), "md5="); ok {
				return s
			}
		}
	}
	return ""
}

// phases measures consecutive phases of one source's update.
type phases struct {
	last time.Time
	d    map[string]time.Duration
}

func newPhases() *phases { return &phases{last: time.Now(), d: map[string]time.Duration{}} }

// mark ends the phase named and starts the next one.
func (p *phases) mark(name string) {
	now := time.Now()
	p.d[name] += now.Sub(p.last)
	p.last = now
}
