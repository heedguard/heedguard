package advisories

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/heedguard/heedguard/internal/store"
)

// FormatVersion is the version of the cache layout. A cache written with
// another version is deleted and downloaded again.
const FormatVersion = 1

// Layout under <Caches>/advisories:
//
//	format                 FormatVersion
//	<eco>/meta.json        cursor in the change index, record count, newest date
//	<eco>/shards/NN.json.gz records, sharded by a hash of the ID
//	<eco>/index.json.gz    normalized package name -> record IDs
//	kev/kev.json.gz        CISA KEV entries
//	kev/meta.json          Last-Modified of the last download
const (
	shards       = 64
	maxCacheFile = 512 << 20 // decompressed size of one cache file
	formatFile   = "format"
	metaFile     = "meta.json"
	indexFile    = "index.json.gz"
	newSuffix    = ".new"
	oldSuffix    = ".old"
	kevDir       = "kev"
	kevFile      = "kev.json.gz"
	cacheSubdir  = "advisories"
)

// ecoMeta is the state of one ecosystem's copy.
type ecoMeta struct {
	// Cursor is the newest time read from the change index, and CursorIDs
	// the IDs listed at exactly that time: the next update reads down to it
	// and skips those. It comes from the index, not from the records, so a
	// record modified again while the index was read cannot move it past
	// changes not yet seen.
	Cursor    time.Time `json:"cursor"`
	CursorIDs []string  `json:"cursor_ids,omitempty"`
	ETag      string    `json:"etag,omitempty"` // of modified_id.csv
	Records   int       `json:"records"`
	Newest    time.Time `json:"newest_modified"` // newest record kept
	// Pending lists records being written. When it is not empty on start,
	// an update died mid-way: the index and the count are rebuilt from the
	// shards.
	Pending []string `json:"pending,omitempty"`
	// Listed is when a query listed each record downloaded, kept or not
	// (not CPython's, invalid, or the CVE-* of a PSF-* record): it is not
	// downloaded again until that changes. It is the list's time, not the
	// record's, which sometimes differ.
	Listed map[string]time.Time `json:"listed,omitempty"`
	// Rev is the feed.rev the copy was parsed with.
	Rev int `json:"rev,omitempty"`
	// Fetched is when a source without an ETag was downloaded.
	Fetched time.Time `json:"fetched,omitzero"`
	// Urgency says that a copy of Debian keeps its urgencies.
	Urgency bool `json:"urgency,omitempty"`
	// Malware says that a copy keeps GitHub's malware mark.
	Malware bool `json:"malware,omitempty"`
}

// githubReviewed are the ecosystems with advisories reviewed by GitHub.
var githubReviewed = []string{"npm", "PyPI", "Go", "crates.io", "RubyGems"}

func cacheDir(cache string) string { return filepath.Join(cache, cacheSubdir) }

// checkFormat deletes the cache if it was written with another layout.
func checkFormat(dir string) error {
	b, err := os.ReadFile(filepath.Join(dir, formatFile))
	if err == nil && strings.TrimSpace(string(b)) == strconv.Itoa(FormatVersion) {
		return nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return store.WriteAtomic(filepath.Join(dir, formatFile), []byte(strconv.Itoa(FormatVersion)+"\n"))
}

func shardOf(id string) int {
	h := fnv.New32a()
	h.Write([]byte(id))
	return int(h.Sum32() % shards)
}

func shardPath(dir string, s int) string {
	return filepath.Join(dir, "shards", fmt.Sprintf("%02d.json.gz", s))
}

func readGz(path string, v any) error {
	f, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	lr := &io.LimitedReader{R: zr, N: maxCacheFile + 1}
	if err := json.NewDecoder(lr).Decode(v); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if lr.N <= 0 {
		return fmt.Errorf("%s: over %d bytes", filepath.Base(path), maxCacheFile)
	}
	return nil
}

func writeGz(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(v); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return store.WriteAtomic(path, buf.Bytes())
}

func readMeta(dir string) (ecoMeta, error) {
	var m ecoMeta
	b, err := os.ReadFile(filepath.Join(dir, metaFile))
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(b, &m)
}

func writeMeta(dir string, m ecoMeta) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteAtomic(filepath.Join(dir, metaFile), append(b, '\n'))
}

func readShard(dir string, s int) (map[string]*Record, error) {
	m := map[string]*Record{}
	err := readGz(shardPath(dir, s), &m)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	return m, err
}

// readShardOnly is readShard for a few of its records: decoding the rest takes
// most of the time and memory of reading it.
func readShardOnly(dir string, s int, ids []string) (map[string]*Record, error) {
	raw := map[string]json.RawMessage{}
	if err := readGz(shardPath(dir, s), &raw); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	m := make(map[string]*Record, len(ids))
	for _, id := range ids {
		b, ok := raw[id]
		if !ok {
			continue
		}
		var r *Record
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, err
		}
		m[id] = r
	}
	return m, nil
}

// writeCopy writes a whole ecosystem copy into dir, which must not exist,
// one shard at a time.
func writeCopy(dir, eco string, recs map[string]*Record, m ecoMeta) error {
	by := make([]map[string]*Record, shards)
	idx := map[string][]string{}
	for id, r := range recs {
		s := shardOf(id)
		if by[s] == nil {
			by[s] = map[string]*Record{}
		}
		by[s][id] = r
		for _, p := range r.packages(eco) {
			idx[p] = append(idx[p], id)
		}
	}
	for s, sh := range by {
		if len(sh) == 0 {
			continue // readShard takes a missing shard as empty
		}
		if err := writeGz(shardPath(dir, s), sh); err != nil {
			return err
		}
	}
	for k := range idx {
		sort.Strings(idx[k])
		idx[k] = slices.Compact(idx[k])
	}
	if err := writeGz(filepath.Join(dir, indexFile), idx); err != nil {
		return err
	}
	return writeMeta(dir, m)
}

// readRawShard reads a shard without decoding its records.
func readRawShard(dir string, s int) (map[string]json.RawMessage, error) {
	m := map[string]json.RawMessage{}
	err := readGz(shardPath(dir, s), &m)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	return m, err
}

// prepareEco finishes or discards what a dead update left in the ecosystem's
// folder and returns its metadata. ok is false when there is no usable copy.
func prepareEco(dir, eco string) (m ecoMeta, ok bool, err error) {
	// A full download is written to <eco>.new and swapped in with two renames.
	if _, err := os.Stat(filepath.Join(dir+newSuffix, metaFile)); err == nil {
		if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
			if err := os.Rename(dir+newSuffix, dir); err != nil {
				return m, false, err
			}
		}
	}
	os.RemoveAll(dir + newSuffix)
	os.RemoveAll(dir + oldSuffix)

	m, err = readMeta(dir)
	if errors.Is(err, os.ErrNotExist) {
		return m, false, nil
	}
	if err != nil {
		return m, false, nil // unreadable: download it again
	}
	if len(m.Pending) > 0 {
		n, newest, err := rebuildIndex(dir, eco)
		if err != nil {
			return m, false, nil
		}
		m.Records, m.Pending = n, nil
		if newest.After(m.Newest) {
			m.Newest = newest
		}
		if err := writeMeta(dir, m); err != nil {
			return m, false, err
		}
	}
	return m, true, nil
}

// rebuildIndex reads every shard and writes the index again.
func rebuildIndex(dir, eco string) (records int, newest time.Time, err error) {
	idx := map[string][]string{}
	for s := range shards {
		sh, err := readShard(dir, s)
		if err != nil {
			return 0, newest, err
		}
		for id, r := range sh {
			records++
			if r.Modified.After(newest) {
				newest = r.Modified
			}
			for _, p := range r.packages(eco) {
				idx[p] = append(idx[p], id)
			}
		}
	}
	for k := range idx {
		sort.Strings(idx[k])
		idx[k] = slices.Compact(idx[k])
	}
	return records, newest, writeGz(filepath.Join(dir, indexFile), idx)
}

// swapIn replaces dir with the complete copy in dir.new.
func swapIn(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		if err := os.Rename(dir, dir+oldSuffix); err != nil {
			return err
		}
	}
	if err := os.Rename(dir+newSuffix, dir); err != nil {
		return err
	}
	return os.RemoveAll(dir + oldSuffix)
}

func insertSorted(list []string, id string) []string {
	i, found := slices.BinarySearch(list, id)
	if found {
		return list
	}
	return slices.Insert(list, i, id)
}

func removeSorted(list []string, id string) []string {
	if i, found := slices.BinarySearch(list, id); found {
		return slices.Delete(list, i, i+1)
	}
	return list
}

// ---------- reading ----------

// DB reads the cache. It is not safe for concurrent use.
type DB struct {
	dir     string
	indexes map[string]map[string][]string
	shards  map[string]map[int]map[string]*Record
	// picked holds the records Prefetch kept, per ecosystem, and which
	// names and IDs it covered (a covered ID may have no record).
	picked      map[string]map[string]*Record
	pickedNames map[string]map[string]bool
	// missing remembers ecosystems never downloaded, so that asking for
	// each of their packages does not read the disk again.
	missing map[string]bool
	// synthetic holds records added in memory, by ecosystem and
	// normalized name: the scan canary (internal/scan).
	synthetic map[string]map[string][]*Record
	// Now is the time AlmaLinux advisories are aged against for Rocky
	// Linux (BackfillDelay); zero is the clock.
	Now time.Time
}

func (d *DB) now() time.Time {
	if d.Now.IsZero() {
		return time.Now()
	}
	return d.Now
}

// Open returns a reader of the cache under the engine's cache folder.
func Open(cache string) *DB {
	return &DB{dir: cacheDir(cache), indexes: map[string]map[string][]string{}, shards: map[string]map[int]map[string]*Record{},
		picked: map[string]map[string]*Record{}, pickedNames: map[string]map[string]bool{},
		missing: map[string]bool{}, synthetic: map[string]map[string][]*Record{}}
}

// Sibling returns another reader of the same copy, without the records added
// to this one. They share what is read of the indexes, which takes a while.
func (d *DB) Sibling() *DB {
	s := Open("")
	s.dir, s.indexes, s.shards, s.missing, s.Now = d.dir, d.indexes, d.shards, d.missing, d.Now
	return s
}

// AddSynthetic adds a record that exists only in this reader, found by
// Lookup and Get even when the ecosystem was never downloaded. It is for
// the scan canary: a record no download can carry.
func (d *DB) AddSynthetic(r *Record) {
	for _, a := range r.Affected {
		eco := a.Package.Ecosystem
		if d.synthetic[eco] == nil {
			d.synthetic[eco] = map[string][]*Record{}
		}
		key := Normalize(eco, a.Package.Name)
		if !slices.Contains(d.synthetic[eco][key], r) {
			d.synthetic[eco][key] = append(d.synthetic[eco][key], r)
		}
	}
}

// Lookup returns the records of ecosystem eco that name package name, sorted
// by ID. An ecosystem never downloaded returns ErrNotDownloaded. For a
// release of Rocky Linux they include the AlmaLinux advisories that fill
// its gaps, and for any but Debian its CVEs without a fix (backfill);
// without that copy, only the release's own.
func (d *DB) Lookup(eco, name string) ([]*Record, error) {
	recs, err := d.lookup(eco, name)
	if err != nil || name == "" {
		return recs, err
	}
	if _, synth := d.synthetic[eco][Normalize(eco, name)]; synth {
		return recs, nil
	}
	// In order: a CVE is pending when neither the release nor what fills
	// its gaps has it.
	for _, from := range backfillFrom(eco) {
		other, err := d.lookup(from, name)
		if errors.Is(err, ErrNotDownloaded) {
			continue // the scan reports it as not verifiable
		} else if err != nil {
			return nil, err
		}
		if extra := backfill(eco, from, name, recs, other, d.now()); len(extra) > 0 {
			recs = append(slices.Clone(recs), extra...)
			slices.SortFunc(recs, func(a, b *Record) int { return strings.Compare(a.ID, b.ID) })
		}
	}
	return recs, nil
}

func (d *DB) lookup(eco, name string) ([]*Record, error) {
	if !knownEcosystem(eco) {
		return nil, fmt.Errorf("unknown ecosystem %q", eco)
	}
	if recs, ok := d.synthetic[eco][Normalize(eco, name)]; ok {
		return slices.Clone(recs), nil
	}
	if d.missing[eco] {
		return nil, ErrNotDownloaded
	}
	dir := filepath.Join(d.dir, ecoDir(eco))
	idx, ok := d.indexes[eco]
	if !ok {
		idx = map[string][]string{}
		if err := readGz(filepath.Join(dir, indexFile), &idx); errors.Is(err, os.ErrNotExist) {
			d.missing[eco] = true
			return nil, ErrNotDownloaded
		} else if err != nil {
			return nil, err
		}
		d.indexes[eco] = idx
		d.shards[eco] = map[int]map[string]*Record{}
	}
	key := Normalize(eco, name)
	if d.pickedNames[eco][key] {
		var out []*Record
		for _, id := range idx[key] {
			if r := d.picked[eco][id]; r != nil {
				out = append(out, r)
			}
		}
		return out, nil
	}
	var out []*Record
	for _, id := range idx[key] {
		s := shardOf(id)
		sh, ok := d.shards[eco][s]
		if !ok {
			var err error
			if sh, err = readShard(dir, s); err != nil {
				return nil, err
			}
			d.shards[eco][s] = sh
		}
		if r := sh[id]; r != nil {
			out = append(out, r)
		}
	}
	return out, nil
}

// Get returns record id of ecosystem eco, or nil if the copy does not
// have it.
func (d *DB) Get(eco, id string) (*Record, error) {
	if !knownEcosystem(eco) {
		return nil, fmt.Errorf("unknown ecosystem %q", eco)
	}
	for _, recs := range d.synthetic[eco] {
		for _, r := range recs {
			if r.ID == id {
				return r, nil
			}
		}
	}
	if _, err := d.Lookup(eco, ""); err != nil {
		return nil, err
	}
	if r, ok := d.picked[eco][id]; ok {
		return r, nil
	}
	s := shardOf(id)
	sh, ok := d.shards[eco][s]
	if !ok {
		var err error
		if sh, err = readShard(filepath.Join(d.dir, ecoDir(eco)), s); err != nil {
			return nil, err
		}
		d.shards[eco][s] = sh
	}
	return sh[id], nil
}

// prefetchWorkers is how many shards Prefetch reads at once.
const prefetchWorkers = 4

// Prefetch reads the records of the given packages and IDs of ecosystem
// eco a few shards at a time and keeps only those, so that Lookup and Get on
// them never hold whole shards: matching a large inventory would otherwise
// keep most of an ecosystem's copy in memory.
func (d *DB) Prefetch(eco string, names, ids []string) error {
	if _, err := d.Lookup(eco, ""); err != nil {
		return err
	}
	idx := d.indexes[eco]
	if d.picked[eco] == nil {
		d.picked[eco], d.pickedNames[eco] = map[string]*Record{}, map[string]bool{}
	}
	byShard := map[int][]string{}
	want := func(id string) {
		if _, ok := d.picked[eco][id]; !ok {
			d.picked[eco][id] = nil
			byShard[shardOf(id)] = append(byShard[shardOf(id)], id)
		}
	}
	for _, n := range names {
		key := Normalize(eco, n)
		for _, id := range idx[key] {
			want(id)
		}
		d.pickedNames[eco][key] = true
	}
	for _, id := range ids {
		want(id)
	}
	// Decompressing is most of a match's time: a few shards at once, each
	// released as soon as its records are picked.
	dir := filepath.Join(d.dir, ecoDir(eco))
	var wg sync.WaitGroup
	var mu sync.Mutex // picked and firstErr
	var firstErr error
	sem := make(chan struct{}, min(prefetchWorkers, runtime.NumCPU()))
	for s, need := range byShard {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			sh, ok := d.shards[eco][s]
			var err error
			if !ok {
				sh, err = readShardOnly(dir, s, need)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				firstErr = cmp.Or(firstErr, err)
				return
			}
			for _, id := range need {
				d.picked[eco][id] = sh[id]
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	for _, from := range backfillFrom(eco) {
		if len(names) == 0 {
			break
		}
		if err := d.Prefetch(from, names, nil); err != nil && !errors.Is(err, ErrNotDownloaded) {
			return err
		}
	}
	return nil
}

// ErrNotDownloaded means an ecosystem has no local copy yet.
var ErrNotDownloaded = errors.New("advisories not downloaded yet")

// KEV returns the CISA KEV entries by CVE ID.
func (d *DB) KEV() (map[string]KEVEntry, error) {
	var k kevCache
	if err := readGz(filepath.Join(d.dir, kevDir, kevFile), &k); errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotDownloaded
	} else if err != nil {
		return nil, err
	}
	out := make(map[string]KEVEntry, len(k.Entries))
	for _, e := range k.Entries {
		out[e.CVE] = e
	}
	return out, nil
}

// Found is a record of the copy and its ecosystem.
type Found struct {
	Ecosystem string
	Record    *Record
}

// Find returns the records whose ID or one of whose aliases is id, with
// letter case ignored, in every downloaded ecosystem of Known and in the
// releases given (a server's, "Debian:13"). It reads every
// shard, one at a time and without keeping it, so that memory stays
// bounded (heedguard check).
func (d *DB) Find(id string, releases ...string) ([]Found, error) {
	var out []Found
	for _, eco := range append(Known(), releases...) {
		if _, err := d.Lookup(eco, ""); errors.Is(err, ErrNotDownloaded) {
			continue
		} else if err != nil {
			return nil, err
		}
		match := func(s string) bool { return strings.EqualFold(s, id) }
		for s := range shards {
			sh, err := readShard(filepath.Join(d.dir, ecoDir(eco)), s)
			if err != nil {
				return nil, err
			}
			for _, r := range sh {
				if match(r.ID) || slices.ContainsFunc(r.Aliases, match) {
					out = append(out, Found{eco, r})
				}
			}
		}
		for _, recs := range d.synthetic[eco] {
			for _, r := range recs {
				if match(r.ID) || slices.ContainsFunc(r.Aliases, match) {
					out = append(out, Found{eco, r})
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		return out[i].Record.ID < out[j].Record.ID
	})
	return out, nil
}
