package advisories

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/heedguard/heedguard/internal/progress"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

// userAgent does not carry the installed version: no source needs it.
const userAgent = "heedguard"

// The only hosts this package talks to.
const (
	DefaultOSVBase = "https://osv-vulnerabilities.storage.googleapis.com"
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// DefaultHomebrewURL is in brew.go.
)

const (
	futureSkew   = 5 * time.Minute
	maxCountDrop = 0.01 // a source may not lose more than 1% of its records
	// Unless it stays that way: sources retire records in bulk. A
	// drop of up to maxHeldDrop is accepted once seen for dropHold.
	maxHeldDrop  = 0.10
	dropHold     = 24 * time.Hour
	fetchWorkers = 8
)

// Updater downloads the sources. The zero value is not usable: use
// NewUpdater, then change fields only in tests.
type Updater struct {
	OSVBase string
	// OSVQueryURL is OSV's batch query, asked only for CPython's
	// repository; MaxOSVQuery, its answer.
	OSVQueryURL string
	MaxOSVQuery int64
	KEVURL      string
	HomebrewURL string
	NodeURL     string
	MacOSURL    string
	SafariURL   string
	Client      *http.Client
	Now         func() time.Time
	MaxZip      int64 // compressed size of one dump
	MaxUnzipped int64 // declared uncompressed size of one dump
	MaxRecord   int64 // one record, compressed or not
	MaxKEV      int64
	MaxHomebrew int64 // advisories.json
	MaxNode     int64 // the archive of Node.js's security working group
	MaxSOFA     int64 // one of SOFA's feeds
	// VSMarketplaceURL is RemovedPackages.md; MaxVSMarketplace, its limit.
	VSMarketplaceURL string
	MaxVSMarketplace int64
	HomebrewCaskURL  string
	ReleasesURL      string // HeedGuard's own releases
	MaxHomebrewCasks int64  // cask.json
	// The runtimes' release calendars.
	EOLNodeURL, EOLPythonURL, EOLGoURL string
	// Canonical's OVAL of USNs and CVEs; MaxOVAL, one file compressed.
	UbuntuOVALBase string
	// The CVEs without a fix of the others.
	RedHatOVALBase, AlpineTrackerBase string
	MaxAlpineTracker                  int64
	MaxOVAL                           int64
	CSVChunk                          int64 // bytes per range request on modified_id.csv
	MaxCSV                            int64 // read no further than this: download the dump instead
	// CVEListBase is where the list of every CVE is; empty, none.
	// MinCVEs is the fewest a whole list has; CVEStall, how long a download
	// may go without a byte; CVERetry, the first wait before going on.
	CVEListBase        string
	MinCVEs            int
	CVEStall, CVERetry time.Duration

	// Partial is an update of some ecosystems only: without KEV, and
	// last_update_at stays, as the others are no newer.
	Partial bool

	// Published are the ecosystems whose list of new releases to follow, and
	// PublishedDays for how long to keep them.
	Published                        []string
	PublishedDays                    int
	PyPIURL, GoIndexURL, RubyGemsURL string

	dir string
}

// NewUpdater returns an updater that keeps its copy under the engine's
// cache folder.
func NewUpdater(cache string) *Updater {
	return &Updater{
		OSVBase:          DefaultOSVBase,
		OSVQueryURL:      DefaultOSVQueryURL,
		MaxOSVQuery:      4 << 20,
		KEVURL:           DefaultKEVURL,
		HomebrewURL:      DefaultHomebrewURL,
		NodeURL:          DefaultNodeURL,
		MacOSURL:         DefaultMacOSURL,
		SafariURL:        DefaultSafariURL,
		Client:           &http.Client{Timeout: 10 * time.Minute, CheckRedirect: checkRedirect},
		Now:              time.Now,
		MaxZip:           2 << 30,
		MaxUnzipped:      8 << 30,
		MaxRecord:        4 << 20,
		MaxKEV:           64 << 20,
		MaxHomebrew:      512 << 20,
		MaxNode:          16 << 20,
		MaxSOFA:          32 << 20,
		VSMarketplaceURL: DefaultVSMarketplaceURL,
		MaxVSMarketplace: 8 << 20,
		HomebrewCaskURL:  DefaultHomebrewCaskURL,
		PyPIURL:          DefaultPyPIURL,
		GoIndexURL:       DefaultGoIndexURL,
		RubyGemsURL:      DefaultRubyGemsURL,
		ReleasesURL:      DefaultReleasesURL,
		MaxHomebrewCasks: 128 << 20,
		EOLNodeURL:       DefaultEOLNodeURL,
		EOLPythonURL:     DefaultEOLPythonURL,
		EOLGoURL:         DefaultEOLGoURL,
		UbuntuOVALBase:   DefaultUbuntuOVALBase,

		RedHatOVALBase:    DefaultRedHatOVALBase,
		AlpineTrackerBase: DefaultAlpineTrackerBase,
		MaxAlpineTracker:  192 << 20,

		MaxOVAL:  32 << 20,
		CSVChunk: 64 << 10,
		MaxCSV:   16 << 20,

		CVEListBase: DefaultCVEListBase,
		MinCVEs:     300_000,
		CVEStall:    time.Minute,
		CVERetry:    5 * time.Second,

		dir: cacheDir(cache),
	}
}

// Run updates the given OSV ecosystems and KEV under the store's lock:
// checks every result against the watermarks in state.json, saves the new
// watermarks and writes one "update" line to the activity log, rejected
// sources included. It returns an error when any source failed; the others
// are still saved.
func (u *Updater) Run(ctx context.Context, st *store.Store, ecosystems []string, run string) ([]Result, error) {
	for _, eco := range ecosystems {
		if !knownEcosystem(eco) {
			return nil, fmt.Errorf("unknown ecosystem %q", eco)
		}
	}
	if err := st.Lock(); err != nil {
		return nil, err
	}
	defer st.Unlock()
	if _, err := st.Migrate(store.StateFile, contract.KindState); err != nil {
		return nil, err
	}
	var state contract.State
	switch err := st.ReadJSON(store.StateFile, contract.KindState, &state); {
	case errors.Is(err, os.ErrNotExist):
		state.Header = contract.Header{Kind: contract.KindState, SchemaVersion: contract.Versions[contract.KindState]}
		state.Identities, state.AdvisoryWatermarks = []contract.Identity{}, []contract.Watermark{}
	case err != nil:
		return nil, err
	}
	if err := os.MkdirAll(u.dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkFormat(u.dir); err != nil {
		return nil, err
	}

	// The lists of new releases, slow and small, meanwhile.
	published := make([]Result, len(u.Published))
	var wg sync.WaitGroup
	for i, eco := range u.Published {
		wg.Go(func() { published[i] = u.syncPublished(ctx, eco) })
	}
	defer wg.Wait()

	var results []Result
	asked := map[string]int{} // the result of each ecosystem
	for i, eco := range ecosystems {
		asked[eco] = i
		progress.Phase("advisories", eco, i, len(ecosystems)+1)
		switch eco {
		case Homebrew:
			results = append(results, u.syncHomebrew(ctx, findWatermark(state, "homebrew")))
			continue
		case Node:
			results = append(results, u.syncNode(ctx, findWatermark(state, "nodejs")))
			continue
		case MacOS:
			results = append(results, u.syncMacOS(ctx, findWatermark(state, "sofa-"+MacOS)))
			continue
		case Safari:
			results = append(results, u.syncSafari(ctx, findWatermark(state, "sofa-"+Safari)))
			continue
		case VSMarketplace:
			results = append(results, u.syncVSMarketplace(ctx, findWatermark(state, "vsmarketplace")))
			continue
		case HomebrewCasks:
			results = append(results, u.syncCasks(ctx, findWatermark(state, "homebrew-casks")))
			continue
		case Releases:
			results = append(results, u.syncReleases(ctx, findWatermark(state, releasesSource)))
			continue
		case EOLNode, EOLPython, EOLGo:
			results = append(results, u.syncEOL(ctx, eco, findWatermark(state, "eol-"+EOLSources[eco])))
			continue
		case CPython:
			results = append(results, u.syncCPython(ctx, findWatermark(state, "osv-"+CPython)))
			continue
		}
		if isPending(eco) {
			results = append(results, u.syncPending(ctx, eco, findWatermark(state, pendingSource(eco))))
			continue
		}
		if _, ok := UbuntuRelease(eco); ok {
			results = append(results, u.syncUbuntu(ctx, eco, findWatermark(state, "usn-"+eco)))
			continue
		}
		r := u.syncEcosystem(ctx, eco, findWatermark(state, "osv-"+eco))
		results = append(results, r)
	}
	if !u.Partial {
		progress.Phase("advisories", "KEV", len(ecosystems), len(ecosystems)+1)
		results = append(results, u.syncKEV(ctx, findWatermark(state, "kev")))
	}

	wg.Wait()
	results = append(results, published...)

	now := u.Now().UTC()
	line := contract.Activity{
		Header: contract.Header{Kind: contract.KindActivity, SchemaVersion: contract.Versions[contract.KindActivity]},
		At:     now, Run: run, Type: "update",
	}
	for eco, i := range asked {
		if !slices.Contains(Ecosystems, eco) {
			continue
		}
		if state.AdvisoriesAskedAt == nil {
			state.AdvisoriesAskedAt = map[string]time.Time{}
		}
		state.AdvisoriesAskedAt[eco] = now
		// A cache that has not caught up yet is asked again.
		if results[i].Mode != "stale_index" {
			state.AdvisoriesWanted = slices.DeleteFunc(state.AdvisoriesWanted, func(e string) bool { return e == eco })
		}
	}
	var failed []error
	behind := false
	for _, r := range results {
		src := contract.UpdateSource{Name: r.Name, Mode: r.Mode, RecordsChanged: r.RecordsChanged, Records: r.Records,
			RecordsSkipped: r.RecordsSkipped, Bytes: r.Bytes, NewestModified: r.NewestModified, SHA256: r.SHA256}
		if len(r.Phases) > 0 {
			src.PhasesMS = map[string]int64{}
			for k, d := range r.Phases {
				src.PhasesMS[k] = d.Milliseconds()
			}
		}
		behind = behind || r.Mode == "stale_index"
		if r.Err != nil {
			src.Error = r.Err.Error()
			var drop *dropError
			if errors.As(r.Err, &drop) {
				wm := findWatermark(state, r.Name)
				wm.Drop = heldDrop(wm, drop.count, now)
				setWatermark(&state, wm)
			}
			// Without its own releases, or the dates of others, the
			// advisories are up to date.
			if r.Name != releasesSource && !strings.HasPrefix(r.Name, publishedPrefix) {
				failed = append(failed, fmt.Errorf("%s: %w", r.Name, r.Err))
			}
		} else if !strings.HasPrefix(r.Name, publishedPrefix) {
			setWatermark(&state, contract.Watermark{Name: r.Name, NewestModified: r.NewestModified.UTC(), Records: r.Records, SHA256: r.SHA256})
		}
		line.Sources = append(line.Sources, src)
	}
	// A source served from a stale cache is not up to date: the date does
	// not move, so that one stuck behind ends up as stale advisories.
	if len(failed) == 0 && !behind && !u.Partial {
		state.LastUpdateAt = &now
	}
	if err := st.WriteJSON(store.StateFile, state); err != nil {
		return results, err
	}
	if err := st.AppendActivity(u.Now().Local().Format("2006-01-02"), line); err != nil {
		return results, err
	}
	return results, errors.Join(failed...)
}

// watermark is the last accepted state of one source.
type watermark = contract.Watermark

func findWatermark(s contract.State, name string) watermark {
	for _, w := range s.AdvisoryWatermarks {
		if w.Name == name {
			return w
		}
	}
	return watermark{Name: name}
}

func setWatermark(s *contract.State, w watermark) {
	for i := range s.AdvisoryWatermarks {
		if s.AdvisoryWatermarks[i].Name == w.Name {
			s.AdvisoryWatermarks[i] = w
			return
		}
	}
	s.AdvisoryWatermarks = append(s.AdvisoryWatermarks, w)
}

// checkIntegrity guards against a stale or cut copy: the newest date never goes back or into
// the future, and the count never drops by more than maxCountDrop, or
// maxHeldDrop when the source has been that way for dropHold: what
// fails for a moment comes back, and what was retired does not.
func (u *Updater) checkIntegrity(name string, wm watermark, newest time.Time, count int) error {
	if newest.After(u.Now().Add(futureSkew)) {
		return fmt.Errorf("%w: %s newest record %s is in the future", ErrRejected, name, newest.Format(time.RFC3339))
	}
	if !wm.NewestModified.IsZero() && newest.Before(wm.NewestModified) {
		return fmt.Errorf("%w: %s newest record went back from %s to %s", ErrRejected, name,
			wm.NewestModified.Format(time.RFC3339), newest.Format(time.RFC3339))
	}
	if !fewer(count, wm.Records, maxCountDrop) {
		return nil
	}
	if d := wm.Drop; d != nil && !fewer(count, wm.Records, maxHeldDrop) && !fewer(count, d.Records, maxCountDrop) && u.Now().Sub(d.Since) >= dropHold {
		return nil
	}
	return &dropError{name, wm.Records, count}
}

// brewLag is how much older than the copy a file of formulae.brew.sh may
// be and still be the same source, not a rollback. GitHub Pages serves it:
// the compressed and the plain file of one deployment carry dates seconds
// apart, there is a new deployment every 10 to 25 minutes, and its caches
// keep the previous one for 10 (measured on 2026-12-27).
const brewLag = time.Hour

// laggingCopy reports whether a download is only a little older than the
// copy, which is then kept: there is nothing new in it, and it is no error.
func laggingCopy(wm watermark, m ecoMeta, have bool, newest time.Time) bool {
	return have && newest.Before(wm.NewestModified) && !m.Newest.Before(wm.NewestModified) &&
		wm.NewestModified.Sub(newest) <= brewLag
}

// fewer reports whether count is below was by more than the margin.
func fewer(count, was int, margin float64) bool {
	return float64(count) < float64(was)*(1-margin)
}

// dropError rejects a download with too few records.
type dropError struct {
	name       string
	was, count int
}

func (e *dropError) Error() string {
	return fmt.Sprintf("%v: %s records dropped from %d to %d", ErrRejected, e.name, e.was, e.count)
}

func (e *dropError) Unwrap() error { return ErrRejected }

// heldDrop is what to remember of a rejected drop: since when, unless the
// source kept losing records, which starts the wait again.
func heldDrop(wm watermark, count int, now time.Time) *contract.RecordDrop {
	if d := wm.Drop; d != nil && !fewer(count, d.Records, maxCountDrop) && !d.Since.After(now) {
		return d
	}
	return &contract.RecordDrop{Since: now, Records: count}
}

func (u *Updater) get(ctx context.Context, url string, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return u.Client.Do(req)
}

// post sends a JSON body.
func (u *Updater) post(ctx context.Context, url string, body []byte) (*http.Response, error) {
	return u.postAs(ctx, url, "application/json", body)
}

func (u *Updater) postAs(ctx context.Context, url, contentType string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Content-Type", contentType)
	return u.Client.Do(req)
}

// counter adds up the bytes read from the network.
type counter struct {
	mu sync.Mutex
	n  int64
}

type countingReader struct {
	r io.Reader
	c *counter
}

func (cr countingReader) Read(p []byte) (int, error) {
	n, err := cr.r.Read(p)
	cr.c.mu.Lock()
	cr.c.n += int64(n)
	cr.c.mu.Unlock()
	return n, err
}

// RunID returns the ID shared by the log lines of one run.
func RunID(t time.Time) string { return "R-" + t.UTC().Format("20060102T150405.000Z") }
