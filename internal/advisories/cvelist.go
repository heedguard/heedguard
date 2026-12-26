package advisories

// The list of every CVE: what `check` says about a CVE
// that none of the advisories matched here names. It is the CVE Program's
// own list, read from the daily releases of CVEProject/cvelistV5, so asking
// about a CVE never opens a connection. It decides nothing: no finding
// comes from it.
//
// The whole list is one archive of about 700 MB, a zip inside a zip. It is
// read as it arrives, without ever being on disk, and only a few validated
// fields of each record are kept. After that, each day's changes are a
// small zip.

import (
	"archive/zip"
	"bufio"
	"bytes"
	"cmp"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

// DefaultCVEListBase is where the CVE Program publishes its releases.
const DefaultCVEListBase = "https://github.com/CVEProject/cvelistV5/releases"

// CVEListSource is the source's name in the activity log.
const CVEListSource = "cvelist"

const (
	cveListDir    = "cvelist"
	cveListLock   = "cvelist.lock"
	cveListFormat = 1
	// maxCVEDays is how many days of changes are caught up one by one; a
	// copy further behind is downloaded whole.
	maxCVEDays = 14
	// cveFullRetry is how long a failed download of the whole list waits.
	cveFullRetry = 24 * time.Hour
	// Limits of the archives.
	maxCVEDelta  = 128 << 20 // a day's changes, compressed
	maxCVERecord = 8 << 20   // one record, compressed or not
	maxCVEFiles  = 5_000_000 // entries of the whole list
	// cveBlock is how much of a shard is gathered before compressing it.
	cveBlock = 256 << 10
	// Limits of what is kept of a record.
	maxCVEProducts = 5
	maxCVEVersions = 5
	maxCVEName     = 80
)

var (
	cveTagRe  = regexp.MustCompile(`/releases/tag/(cve_([0-9]{4}-[0-9]{2}-[0-9]{2})_(?:([0-2][0-9]00Z)|at_end_of_day))$`)
	cveFileRe = regexp.MustCompile(`(?:^|/)(CVE-[0-9]{4}-[0-9]{4,7})\.json$`)
	// A version is only ever shown, but it comes from anyone: plain ASCII.
	cveVersionRe = regexp.MustCompile(`^[0-9A-Za-z<>=][0-9A-Za-z .,:+~_*<>=()/-]{0,59}$`)
)

// cveMeta says how far the copy is. Records is 0 while there is none.
type cveMeta struct {
	Format int `json:"format"`
	// Day is the last day whose changes were taken, whole when Release is
	// that of its end.
	Day     string    `json:"day,omitempty"`
	Release string    `json:"release,omitempty"`
	Records int       `json:"records"`
	Newest  time.Time `json:"newest,omitzero"`
	// FullFailed is when downloading the whole list last failed.
	FullFailed time.Time `json:"full_failed,omitzero"`
}

// SyncCVEList brings the list of every CVE up to date. The whole list is
// downloaded only with full; without it and without a copy, it does
// nothing. It does not take the store's lock, which would keep a scan
// waiting for minutes, but one of its own.
func (u *Updater) SyncCVEList(ctx context.Context, full bool) (res Result) {
	res = Result{Name: CVEListSource, Mode: "unchanged"}
	if u.CVEListBase == "" {
		return res
	}
	c := &counter{}
	defer func() { res.Bytes = c.n }()
	fail := func(err error) Result {
		res.Mode, res.Err = "error", err
		if errors.Is(err, ErrRejected) {
			res.Mode = "rejected"
		}
		return res
	}
	parent := filepath.Dir(u.dir)
	dir := filepath.Join(parent, cveListDir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fail(err)
	}
	lock, err := os.OpenFile(filepath.Join(parent, cveListLock), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return fail(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return res // another run is at it
	}
	os.RemoveAll(dir + newSuffix)
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		os.Rename(dir+oldSuffix, dir) // a swap that died half way
	}
	os.RemoveAll(dir + oldSuffix)

	meta := readCVEMeta(dir)
	res.Records, res.NewestModified = meta.Records, meta.Newest
	if meta.Records == 0 && !full {
		return res
	}
	rel, err := u.latestCVERelease(ctx)
	if err != nil {
		return fail(err)
	}
	if rel.day > u.Now().UTC().Add(futureSkew).Format(time.DateOnly) {
		return fail(fmt.Errorf("%w: %s is a release of the future", ErrRejected, rel.tag))
	}
	if meta.Records > 0 && rel.day < meta.Day {
		return fail(fmt.Errorf("%w: the latest release went back from %s to %s", ErrRejected, meta.Day, rel.day))
	}
	if meta.Records > 0 && meta.Release == rel.tag {
		return res
	}
	if meta.Records == 0 || daysBetween(meta.Day, rel.day) > maxCVEDays {
		if !full || !meta.FullFailed.IsZero() && u.Now().Sub(meta.FullFailed) < cveFullRetry && !u.Now().Before(meta.FullFailed) {
			return res
		}
		next, skipped, err := u.downloadCVEList(ctx, dir, rel, meta, c)
		if err != nil {
			os.RemoveAll(dir + newSuffix)
			meta.Format, meta.FullFailed = cveListFormat, u.Now().UTC()
			if werr := writeCVEMeta(dir, meta); werr != nil {
				err = errors.Join(err, werr)
			}
			return fail(err)
		}
		meta = next
		res.Mode, res.RecordsChanged, res.RecordsSkipped = "full", meta.Records, skipped
		res.Records, res.NewestModified = meta.Records, meta.Newest
	}
	changed, skipped, err := u.catchUpCVEs(ctx, dir, rel, &meta, c)
	res.RecordsSkipped += skipped
	if err != nil {
		return fail(err)
	}
	if res.Mode != "full" {
		res.Mode, res.RecordsChanged = "incremental", changed
	}
	res.Records, res.NewestModified = meta.Records, meta.Newest
	return res
}

// cveRelease is one release: of an hour of a day, or of its end.
type cveRelease struct{ tag, day, hour string }

func dayEnd(day string) cveRelease { return cveRelease{tag: "cve_" + day + "_at_end_of_day", day: day} }

func hourly(day string, hour int) cveRelease {
	h := fmt.Sprintf("%02d00Z", hour)
	return cveRelease{"cve_" + day + "_" + h, day, h}
}

// delta is the file with the day's changes up to the release.
func (r cveRelease) delta() string {
	return r.day + "_delta_CVEs_at_" + cmp.Or(r.hour, "end_of_day") + ".zip"
}

func daysBetween(a, b string) int {
	x, err1 := time.Parse(time.DateOnly, a)
	y, err2 := time.Parse(time.DateOnly, b)
	if err1 != nil || err2 != nil {
		return maxCVEDays + 1
	}
	return int(y.Sub(x).Hours() / 24)
}

func nextDay(day string) string {
	t, _ := time.Parse(time.DateOnly, day)
	return t.AddDate(0, 0, 1).Format(time.DateOnly)
}

// latestCVERelease reads where "latest" redirects to.
func (u *Updater) latestCVERelease(ctx context.Context) (cveRelease, error) {
	client := *u.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	v := *u
	v.Client = &client
	resp, err := v.get(ctx, u.CVEListBase+"/latest", nil)
	if err != nil {
		return cveRelease{}, err
	}
	resp.Body.Close()
	m := cveTagRe.FindStringSubmatch(resp.Header.Get("Location"))
	if m == nil {
		return cveRelease{}, fmt.Errorf("list of CVEs: no latest release (HTTP %d)", resp.StatusCode)
	}
	if _, err := time.Parse(time.DateOnly, m[2]); err != nil {
		return cveRelease{}, fmt.Errorf("list of CVEs: release %s: %w", m[1], err)
	}
	return cveRelease{m[1], m[2], m[3]}, nil
}

var errCVEMissing = errors.New("not published")

// catchUpCVEs takes the changes from the copy's day to the release. The
// files of a day hold all its changes so far, so taking one twice, after a
// run that died, changes nothing.
func (u *Updater) catchUpCVEs(ctx context.Context, dir string, to cveRelease, meta *cveMeta, c *counter) (changed, skipped int, err error) {
	var todo []cveRelease
	day := meta.Day
	if meta.Release == dayEnd(day).tag {
		day = nextDay(day)
	}
	for ; day < to.day; day = nextDay(day) {
		todo = append(todo, dayEnd(day))
	}
	news := map[string]*contract.CVEInfo{}
	for _, r := range append(todo, to) {
		body, err := u.cveFile(ctx, r, r.delta(), c)
		if err != nil {
			return 0, skipped, err
		}
		n, err := readCVEDelta(body, news)
		skipped += n
		if err != nil {
			return 0, skipped, fmt.Errorf("list of CVEs: %s: %w", r.delta(), err)
		}
	}
	next := *meta
	next.Day, next.Release = to.day, to.tag
	for _, e := range news {
		if e.Updated.After(u.Now().Add(futureSkew)) {
			return 0, skipped, fmt.Errorf("%w: %s changed in the future", ErrRejected, e.ID)
		}
		if e.Updated.After(next.Newest) {
			next.Newest = e.Updated
		}
	}
	by := map[int]map[string]*contract.CVEInfo{}
	for id, e := range news {
		s := shardOf(id)
		if by[s] == nil {
			by[s] = map[string]*contract.CVEInfo{}
		}
		by[s][id] = e
	}
	for s, m := range by {
		added, err := mergeCVEShard(cveShardPath(dir, s), m)
		if err != nil {
			return 0, skipped, err
		}
		next.Records += added
	}
	if err := writeCVEMeta(dir, next); err != nil {
		return 0, skipped, err
	}
	*meta = next
	return len(news), skipped, nil
}

func (u *Updater) cveFile(ctx context.Context, r cveRelease, name string, c *counter) ([]byte, error) {
	resp, err := u.get(ctx, u.CVEListBase+"/download/"+r.tag+"/"+name, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("list of CVEs: %s: %w", name, errCVEMissing)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list of CVEs: %s: HTTP %d", name, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(countingReader{resp.Body, c}, maxCVEDelta+1))
	if err == nil && len(b) > maxCVEDelta {
		err = fmt.Errorf("list of CVEs: %s: over %d bytes", name, maxCVEDelta)
	}
	return b, err
}

func readCVEDelta(body []byte, into map[string]*contract.CVEInfo) (skipped int, err error) {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return 0, err
	}
	for _, f := range zr.File {
		m := cveFileRe.FindStringSubmatch(f.Name)
		if m == nil {
			continue
		}
		if f.UncompressedSize64 > maxCVERecord {
			skipped++
			continue
		}
		r, err := f.Open()
		if err != nil {
			return skipped, err
		}
		b, err := io.ReadAll(io.LimitReader(r, maxCVERecord))
		r.Close()
		if err != nil {
			return skipped, err
		}
		if e := parseCVE(m[1], b); e != nil {
			into[e.ID] = e
		} else {
			skipped++
		}
	}
	return skipped, nil
}

// ---------- the whole list ----------

// downloadCVEList replaces the copy with the whole list as it was at the
// start of the release's day.
func (u *Updater) downloadCVEList(ctx context.Context, dir string, rel cveRelease, old cveMeta, c *counter) (cveMeta, int, error) {
	name := rel.day + "_all_CVEs_at_midnight.zip.zip"
	// The release of a day's end does not carry the list; that day's last
	// hours do, when there was one.
	from := []cveRelease{rel}
	if rel.hour == "" {
		from = nil
		for h := 23; h >= 0; h-- {
			from = append(from, hourly(rel.day, h))
		}
	}
	var body *resumed
	err := errCVEMissing
	for _, r := range from {
		body, err = u.resume(ctx, u.CVEListBase+"/download/"+r.tag+"/"+name, c)
		if !errors.Is(err, errCVEMissing) {
			break
		}
	}
	if err != nil {
		return old, 0, fmt.Errorf("list of CVEs: %s: %w", name, err)
	}
	defer body.Close()
	meta := cveMeta{Format: cveListFormat, Day: rel.day}
	w := newCVEWriter(dir + newSuffix)
	limit := u.Now().Add(futureSkew)
	skipped, err := readCVEArchive(bufio.NewReaderSize(body, 1<<20), func(e *contract.CVEInfo) error {
		if e.Updated.After(limit) {
			return fmt.Errorf("%w: %s changed in the future", ErrRejected, e.ID)
		}
		if e.Updated.After(meta.Newest) {
			meta.Newest = e.Updated
		}
		meta.Records++
		return w.add(e)
	})
	if err == nil {
		err = w.close()
	}
	if err != nil {
		return old, skipped, fmt.Errorf("list of CVEs: %w", err)
	}
	if meta.Records < u.MinCVEs || fewer(meta.Records, old.Records, maxCountDrop) {
		return old, skipped, fmt.Errorf("%w: the list of CVEs has %d records, and had %d", ErrRejected, meta.Records, old.Records)
	}
	if err := writeCVEMeta(dir+newSuffix, meta); err != nil {
		return old, skipped, err
	}
	return meta, skipped, swapIn(dir)
}

const (
	zipLocal   = 0x04034b50
	zipCentral = 0x02014b50
)

type zipHeader struct {
	Sig                                uint32
	Version, Flags, Method, Time, Date uint16
	CRC, Compressed, Size              uint32
	NameLen, ExtraLen                  uint16
}

// zipEntry reads the header of the next entry of a zip as it arrives. ok is
// false at the end of the entries.
func zipEntry(r io.Reader) (h zipHeader, name string, ok bool, err error) {
	var b [30]byte
	if _, err := io.ReadFull(r, b[:4]); err != nil {
		return h, "", false, noEOF(err)
	}
	switch sig := binary.LittleEndian.Uint32(b[:4]); sig {
	case zipLocal:
	case zipCentral:
		return h, "", false, nil
	default:
		return h, "", false, fmt.Errorf("not a zip entry: %08x", sig)
	}
	if _, err := io.ReadFull(r, b[4:]); err != nil {
		return h, "", false, noEOF(err)
	}
	if err := binary.Read(bytes.NewReader(b[:]), binary.LittleEndian, &h); err != nil {
		return h, "", false, err
	}
	rest := make([]byte, int(h.NameLen)+int(h.ExtraLen))
	if _, err := io.ReadFull(r, rest); err != nil {
		return h, "", false, noEOF(err)
	}
	return h, string(rest[:h.NameLen]), true, nil
}

func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readCVEArchive reads the list as it arrives: a zip whose only file is a
// zip with one file per CVE. The inner one gives every size before its
// data, and each file's checksum is verified; reaching its directory means
// that no file is missing.
func readCVEArchive(r *bufio.Reader, each func(*contract.CVEInfo) error) (skipped int, err error) {
	outer, name, ok, err := zipEntry(r)
	if err != nil {
		return 0, err
	}
	if !ok || name != "cves.zip" || outer.Method != 0 && outer.Method != 8 {
		return 0, errors.New("the archive does not have the expected form")
	}
	var src io.Reader = r
	if outer.Method == 8 {
		src = flate.NewReader(r)
	}
	in := bufio.NewReaderSize(src, 1<<20)
	inflate := flate.NewReader(nil)
	var packed, plain bytes.Buffer
	for range maxCVEFiles {
		h, name, ok, err := zipEntry(in)
		if err != nil {
			return skipped, err
		}
		if !ok {
			return skipped, nil
		}
		if h.Flags&8 != 0 && h.Compressed == 0 || h.Compressed == 0xffffffff {
			return skipped, fmt.Errorf("%.80q does not say its size", name)
		}
		m := cveFileRe.FindStringSubmatch(name)
		if m == nil || h.Compressed > maxCVERecord || h.Size > maxCVERecord {
			if m != nil {
				skipped++
			}
			if _, err := io.CopyN(io.Discard, in, int64(h.Compressed)); err != nil {
				return skipped, noEOF(err)
			}
			continue
		}
		packed.Reset()
		if _, err := io.CopyN(&packed, in, int64(h.Compressed)); err != nil {
			return skipped, noEOF(err)
		}
		body := packed.Bytes()
		switch h.Method {
		case 0:
		case 8:
			if err := inflate.(flate.Resetter).Reset(&packed, nil); err != nil {
				return skipped, err
			}
			plain.Reset()
			if _, err := io.Copy(&plain, io.LimitReader(inflate, int64(h.Size)+1)); err != nil {
				return skipped, fmt.Errorf("%s: %w", m[1], err)
			}
			body = plain.Bytes()
		default:
			return skipped, fmt.Errorf("%s: compression method %d", m[1], h.Method)
		}
		if len(body) != int(h.Size) || crc32.ChecksumIEEE(body) != h.CRC {
			return skipped, fmt.Errorf("%s: wrong checksum", m[1])
		}
		e := parseCVE(m[1], body)
		if e == nil {
			skipped++
			continue
		}
		if err := each(e); err != nil {
			return skipped, err
		}
	}
	return skipped, fmt.Errorf("over %d files", maxCVEFiles)
}

// resumed is a long download that goes on where it was when the connection
// drops or stalls: the Mac slept, or the network changed.
type resumed struct {
	u      *Updater
	ctx    context.Context
	url    string
	c      *counter
	client *http.Client

	etag   string
	at     int64
	total  int64
	body   io.ReadCloser
	cancel context.CancelFunc
	fails  int // in a row, without a byte
}

const maxCVEFails = 10

func (u *Updater) resume(ctx context.Context, url string, c *counter) (*resumed, error) {
	client := *u.Client
	client.Timeout = 0 // it takes as long as it takes; a stall is cut in Read
	r := &resumed{u: u, ctx: ctx, url: url, c: c, client: &client}
	return r, r.open()
}

func (r *resumed) open() error {
	ctx, cancel := context.WithCancel(r.ctx)
	stall := time.AfterFunc(r.u.CVEStall, cancel)
	defer stall.Stop()
	v := *r.u
	v.Client = r.client
	hdr := map[string]string{}
	if r.at > 0 {
		hdr["Range"] = fmt.Sprintf("bytes=%d-", r.at)
	}
	resp, err := v.get(ctx, r.url, hdr)
	if err != nil {
		cancel()
		return err
	}
	bad := func(err error) error {
		resp.Body.Close()
		cancel()
		return err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return bad(errCVEMissing)
	case r.at == 0 && resp.StatusCode == http.StatusOK:
		r.etag, r.total = resp.Header.Get("ETag"), resp.ContentLength
		if r.total <= 0 || r.total > r.u.MaxZip {
			return bad(fmt.Errorf("size %d", r.total))
		}
	case r.at > 0 && resp.StatusCode == http.StatusPartialContent:
		if resp.Header.Get("ETag") != r.etag || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", r.at, r.total-1, r.total) {
			return bad(fmt.Errorf("%w: the file changed while it was downloaded", ErrRejected))
		}
	default:
		return bad(fmt.Errorf("HTTP %d", resp.StatusCode))
	}
	r.body, r.cancel = resp.Body, cancel
	return nil
}

func (r *resumed) Read(p []byte) (int, error) {
	for {
		if r.at >= r.total {
			return 0, io.EOF
		}
		var err error
		if r.body == nil {
			err = r.open()
		}
		if err == nil {
			stall := time.AfterFunc(r.u.CVEStall, r.cancel)
			var n int
			n, err = r.body.Read(p)
			stall.Stop()
			if n > 0 {
				r.at += int64(n)
				r.fails = 0
				r.c.mu.Lock()
				r.c.n += int64(n)
				r.c.mu.Unlock()
				return n, nil // an error comes back on the next read
			}
			if err == nil {
				continue
			}
			r.Close()
		}
		r.fails++
		if r.ctx.Err() != nil || errors.Is(err, ErrRejected) || errors.Is(err, errCVEMissing) || r.fails >= maxCVEFails {
			return 0, fmt.Errorf("after %d of %d bytes: %w", r.at, r.total, noEOF(err))
		}
		select {
		case <-r.ctx.Done():
		case <-time.After(r.u.CVERetry * time.Duration(r.fails)):
		}
	}
}

func (r *resumed) Close() error {
	if r.body == nil {
		return nil
	}
	err := r.body.Close()
	r.cancel()
	r.body = nil
	return err
}

// ---------- the copy ----------

// A shard is JSON lines, compressed in blocks: a gzip file may be several,
// one after another. So the whole list is written holding only the open
// block of each shard.
func cveShardPath(dir string, s int) string {
	return filepath.Join(dir, fmt.Sprintf("%02d.jsonl.gz", s))
}

type cveWriter struct {
	dir  string
	open [shards]bytes.Buffer
	zw   *gzip.Writer
}

func newCVEWriter(dir string) *cveWriter {
	return &cveWriter{dir: dir, zw: gzip.NewWriter(io.Discard)}
}

func (w *cveWriter) add(e *contract.CVEInfo) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s := shardOf(e.ID)
	w.open[s].Write(b)
	w.open[s].WriteByte('\n')
	if w.open[s].Len() < cveBlock {
		return nil
	}
	return w.flush(s)
}

func (w *cveWriter) flush(s int) error {
	if w.open[s].Len() == 0 {
		return nil
	}
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(cveShardPath(w.dir, s), os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	w.zw.Reset(f)
	_, err = w.open[s].WriteTo(w.zw)
	return errors.Join(err, w.zw.Close(), f.Close())
}

func (w *cveWriter) close() error {
	for s := range shards {
		if err := w.flush(s); err != nil {
			return err
		}
	}
	return nil
}

// eachCVELine calls f with every line of a shard; a missing one is empty.
func eachCVELine(path string, f func([]byte) error) error {
	fh, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer fh.Close()
	zr, err := gzip.NewReader(fh)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(io.LimitReader(zr, maxCacheFile))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if err := f(sc.Bytes()); err != nil {
			return err
		}
	}
	return sc.Err()
}

// cveLineID is the ID of a line, without decoding it: it goes first.
func cveLineID(line []byte) string {
	rest, ok := bytes.CutPrefix(line, []byte(`{"id":"`))
	id, _, ok2 := bytes.Cut(rest, []byte(`"`))
	if !ok || !ok2 {
		return ""
	}
	return string(id)
}

func mergeCVEShard(path string, news map[string]*contract.CVEInfo) (added int, err error) {
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	seen := 0
	err = eachCVELine(path, func(line []byte) error {
		if news[cveLineID(line)] != nil {
			seen++
			return nil
		}
		zw.Write(line)
		_, err := zw.Write([]byte{'\n'})
		return err
	})
	if err != nil {
		return 0, err
	}
	enc := json.NewEncoder(zw)
	enc.SetEscapeHTML(false)
	for _, e := range news {
		if err := enc.Encode(e); err != nil {
			return 0, err
		}
	}
	if err := zw.Close(); err != nil {
		return 0, err
	}
	return len(news) - seen, store.WriteAtomic(path, out.Bytes())
}

// readCVEMeta returns an empty state when there is no copy, or it has
// another form: it is downloaded again.
func readCVEMeta(dir string) cveMeta {
	var m cveMeta
	b, err := os.ReadFile(filepath.Join(dir, metaFile))
	if err != nil || json.Unmarshal(b, &m) != nil || m.Format != cveListFormat {
		return cveMeta{}
	}
	return m
}

func writeCVEMeta(dir string, m cveMeta) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return store.WriteAtomic(filepath.Join(dir, metaFile), append(b, '\n'))
}

// FindCVE looks a CVE up in the list of all of them. have is false while
// there is no copy.
func FindCVE(cache, id string) (e *contract.CVEInfo, have bool, err error) {
	dir := filepath.Join(cache, cveListDir)
	if readCVEMeta(dir).Records == 0 {
		return nil, false, nil
	}
	id = strings.ToUpper(id)
	err = eachCVELine(cveShardPath(dir, shardOf(id)), func(line []byte) error {
		if cveLineID(line) != id {
			return nil
		}
		e = &contract.CVEInfo{}
		return json.Unmarshal(line, e)
	})
	return e, true, err
}

// RemoveCVEList deletes the copy: the user turned the list off.
func RemoveCVEList(cache string) error {
	return os.RemoveAll(filepath.Join(cache, cveListDir))
}

// ---------- one record ----------

type cveDoc struct {
	Meta struct {
		ID        string `json:"cveId"`
		State     string `json:"state"`
		Published string `json:"datePublished"`
		Updated   string `json:"dateUpdated"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA cveContainer   `json:"cna"`
		ADP []cveContainer `json:"adp"`
	} `json:"containers"`
}

type cveContainer struct {
	Affected []struct {
		Vendor   string `json:"vendor"`
		Product  string `json:"product"`
		Package  string `json:"packageName"`
		Default  string `json:"defaultStatus"`
		Versions []struct {
			Version         string            `json:"version"`
			Status          string            `json:"status"`
			Type            string            `json:"versionType"`
			LessThan        string            `json:"lessThan"`
			LessThanOrEqual string            `json:"lessThanOrEqual"`
			Changes         []json.RawMessage `json:"changes"`
		} `json:"versions"`
	} `json:"affected"`
	Metrics []struct {
		V4  *cveScore `json:"cvssV4_0"`
		V31 *cveScore `json:"cvssV3_1"`
		V30 *cveScore `json:"cvssV3_0"`
	} `json:"metrics"`
}

type cveScore struct {
	Score float64 `json:"baseScore"`
}

// parseCVE keeps the fields of a record that can be shown, each validated,
// or returns nil for one that is not the CVE its file says. The title and
// the description are left out: they are free text by anyone.
func parseCVE(id string, body []byte) *contract.CVEInfo {
	var d cveDoc
	if json.Unmarshal(body, &d) != nil || d.Meta.ID != id {
		return nil
	}
	e := &contract.CVEInfo{ID: id, Published: cveTime(d.Meta.Published), Updated: cveTime(d.Meta.Updated)}
	switch d.Meta.State {
	case "PUBLISHED":
	case "REJECTED":
		e.Rejected = true
		return e
	default:
		return nil
	}
	// The CVE's own authority first; then those that complete it.
	for _, c := range append([]cveContainer{d.Containers.CNA}, d.Containers.ADP...) {
		if e.Severity == "" {
			e.Severity, e.Score = c.severity()
		}
		if len(e.Products) == 0 {
			e.Products, e.MoreProducts = c.products()
		}
	}
	return e
}

// cveTime reads a date; some records leave the time zone out, which is UTC.
func cveTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Truncate(time.Second)
		}
	}
	return time.Time{}
}

// severity is the band of the newest CVSS version it has, from the score.
func (c cveContainer) severity() (string, float64) {
	var best *cveScore
	rank := 0
	for _, m := range c.Metrics {
		for i, s := range []*cveScore{m.V30, m.V31, m.V4} {
			if s != nil && s.Score >= 0 && s.Score <= 10 && i+1 > rank {
				best, rank = s, i+1
			}
		}
	}
	switch {
	case best == nil:
		return "", 0
	case best.Score >= 9:
		return "CRITICAL", best.Score
	case best.Score >= 7:
		return "HIGH", best.Score
	case best.Score >= 4:
		return "MODERATE", best.Score
	case best.Score > 0:
		return "LOW", best.Score
	}
	return "", 0
}

func (c cveContainer) products() (out []contract.CVEProduct, more int) {
	for _, a := range c.Affected {
		p := contract.CVEProduct{Vendor: cveName(a.Vendor), Product: cmp.Or(cveName(a.Product), cveName(a.Package))}
		if p.Product == "" {
			continue
		}
		anyAffected := false
		for _, v := range a.Versions {
			if v.Status != "affected" {
				continue
			}
			anyAffected = true
			s, all := cveRange(v.Version, v.LessThan, v.LessThanOrEqual)
			switch {
			case v.Type == "git" || len(v.Changes) > 0 || s == "" && !all:
				p.MoreVersions = true
			case all:
				p.AllVersions = true
			case !slices.Contains(p.Versions, s):
				p.Versions = append(p.Versions, s)
			}
		}
		if !anyAffected && a.Default == "affected" {
			p.AllVersions = len(a.Versions) == 0
			p.MoreVersions = !p.AllVersions
		} else if !anyAffected && (len(a.Versions) > 0 || a.Default == "unaffected") {
			continue // listed to say that it is not affected
		}
		i := slices.IndexFunc(out, func(q contract.CVEProduct) bool { return q.Vendor == p.Vendor && q.Product == p.Product })
		if i < 0 {
			if len(out) == maxCVEProducts {
				more++
				continue
			}
			out = append(out, contract.CVEProduct{Vendor: p.Vendor, Product: p.Product})
			i = len(out) - 1
		}
		q := &out[i]
		q.AllVersions = q.AllVersions || p.AllVersions
		q.MoreVersions = q.MoreVersions || p.MoreVersions
		for _, s := range p.Versions {
			if !slices.Contains(q.Versions, s) {
				q.Versions = append(q.Versions, s)
			}
		}
		if len(q.Versions) > maxCVEVersions {
			q.Versions, q.MoreVersions = q.Versions[:maxCVEVersions], true
		}
	}
	return out, more
}

// cveRange writes an affected range with symbols, the same in every
// language: "<= 3.2.35". all is every version; both empty, one that cannot
// be shown.
func cveRange(from, before, through string) (s string, all bool) {
	from, before, through = strings.TrimSpace(from), strings.TrimSpace(before), strings.TrimSpace(through)
	start := from
	if noValue(from) || from == "0" || from == "*" {
		start = ""
	}
	end := ""
	switch {
	case before == "*" || through == "*":
	case before != "":
		end = "< " + before
	case through != "":
		end = "<= " + through
	case start == "":
		return "", from == "*"
	default:
		end, start = start, "" // one version
	}
	for _, v := range []string{start, before, through, from} {
		if v != "" && v != "*" && v != "-" && !cveVersionRe.MatchString(v) {
			return "", false
		}
	}
	switch {
	case start == "" && end == "":
		return "", true
	case end == "":
		return ">= " + start, false
	case start == "":
		return end, false
	}
	return ">= " + start + ", " + end, false
}

func noValue(s string) bool {
	switch strings.ToLower(s) {
	case "", "n/a", "na", "-", "unknown", "unspecified", "none":
		return true
	}
	return false
}

// cveName is a vendor's or a product's name as plain text on one line:
// printable characters only, so nothing that hides or turns text around,
// and short.
func cveName(s string) string {
	if !utf8.ValidString(s) {
		return ""
	}
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if noValue(s) {
		return ""
	}
	if r := []rune(s); len(r) > maxCVEName {
		s = strings.TrimSpace(string(r[:maxCVEName-1])) + "…"
	}
	return s
}
