package advisories

import (
	"bytes"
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
	"strconv"
	"strings"
	"time"
)

// CPython is the ecosystem of the Python interpreter. Its advisories are
// the records of OSV's GIT ecosystem filed against github.com/python/cpython
// and listing the affected tags: the Python Software
// Foundation's (PSF-*), and the CVE-* that OSV makes from the CVE list,
// which are the only ones of what the PSF published after its own sync
// broke in November 2026. A CVE-* that a PSF-* record names as an
// alias is left out: it is the same advisory.
//
// Which records there are comes from one query to OSV's API that names
// only the repository, never a version: the same request on every Mac,
// with nothing of the inventory (23 KB for 369 records on 2026-12-18).
// The GIT dump is 236 MB, and its modified_id.csv cannot tell a CVE-* of
// CPython from the other 140,000. Then only the new or changed records
// are downloaded, one by one, from the bucket.
const (
	CPython     = "CPython"
	cpythonGit  = "GIT"
	cpythonRepo = "https://github.com/python/cpython"
	// DefaultOSVQueryURL is OSV's batch query, which answers with IDs and
	// modified times only.
	DefaultOSVQueryURL = "https://api.osv.dev/v1/querybatch"
)

var (
	cpythonIDRe = regexp.MustCompile(`^(PSF-[0-9]{4}-[0-9]{1,6}|CVE-[0-9]{4}-[0-9]{4,7})$`)
	// Release tags: v3.12.1, v3.13.0rc2.
	cpythonTagRe = regexp.MustCompile(`^v?([0-9]{1,2})\.([0-9]{1,3})\.([0-9]{1,3})((?:a|b|rc)[0-9]{1,3})?$`)
)

// listedRecord is a record as OSV's query lists it.
type listedRecord struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
}

// cpythonList asks OSV which records there are for CPython's repository.
// IDs of another form (OSV-*, PYSEC-*) are left out. An answer of more
// than one page is an error: a page left out would drop records quietly.
func (u *Updater) cpythonList(ctx context.Context, c *counter) ([]listedRecord, error) {
	q := `{"queries":[{"package":{"ecosystem":"` + cpythonGit + `","name":"` + cpythonRepo + `"}}]}`
	resp, err := u.post(ctx, u.OSVQueryURL, []byte(q))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV query: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(countingReader{resp.Body, c}, u.MaxOSVQuery+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > u.MaxOSVQuery {
		return nil, fmt.Errorf("OSV query: over %d bytes", u.MaxOSVQuery)
	}
	var doc struct {
		Results []struct {
			Vulns         []listedRecord `json:"vulns"`
			NextPageToken string         `json:"next_page_token"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("OSV query: %w", err)
	}
	if len(doc.Results) != 1 || doc.Results[0].NextPageToken != "" {
		return nil, errors.New("OSV query: not one page of results")
	}
	var out []listedRecord
	for _, v := range doc.Results[0].Vulns {
		if cpythonIDRe.MatchString(v.ID) {
			out = append(out, v)
		}
	}
	return out, nil
}

// syncCPython brings the CPython copy up to date. The whole copy is small
// (a few hundred records) and is rewritten on every change, since a
// record's fixed versions depend on the releases all records list.
func (u *Updater) syncCPython(ctx context.Context, wm watermark) (res Result) {
	res = Result{Name: "osv-" + CPython}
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

	dir := filepath.Join(u.dir, CPython)
	m, ok, err := prepareEco(dir, CPython)
	if err != nil {
		return fail(err)
	}
	old := map[string]*Record{}
	if ok {
		if old, err = readAll(dir); err != nil {
			return fail(err)
		}
	}
	list, err := u.cpythonList(ctx, c)
	ph.mark("list")
	if err != nil {
		return fail(err)
	}

	// PSF records first: their aliases say which CVE-* to leave out.
	recs, changed, listed, fetchedAny := map[string]*Record{}, []string{}, map[string]time.Time{}, false
	var bodies [][]byte
	take := func(psf bool, skip func(string) bool) error {
		var ids []string
		for _, l := range list {
			if strings.HasPrefix(l.ID, "PSF-") != psf || skip(l.ID) {
				continue
			}
			if at, seen := m.Listed[l.ID]; seen && !l.Modified.After(at) {
				if o := old[l.ID]; o != nil {
					recs[l.ID] = o
				}
				listed[l.ID] = at
				continue
			}
			ids = append(ids, l.ID)
			listed[l.ID] = l.Modified
		}
		fetched, bs, skipped, err := u.fetchRecords(ctx, cpythonGit, ids, c)
		if err != nil {
			return err
		}
		res.RecordsSkipped += skipped
		bodies = append(bodies, bs...)
		fetchedAny = fetchedAny || len(ids) > 0
		for _, r := range fetched {
			recs[r.ID] = r
			changed = append(changed, r.ID)
		}
		return nil
	}
	if err := take(true, func(string) bool { return false }); err != nil {
		return fail(err)
	}
	aliased := map[string]bool{}
	for _, r := range recs {
		for _, a := range r.Aliases {
			aliased[a] = true
		}
	}
	if err := take(false, func(id string) bool { return aliased[id] }); err != nil {
		return fail(err)
	}
	for id, r := range recs {
		if !strings.HasPrefix(id, "PSF-") && slices.ContainsFunc(r.Aliases, func(a string) bool { return strings.HasPrefix(a, "PSF-") }) {
			delete(recs, id)
			changed = slices.DeleteFunc(changed, func(c string) bool { return c == id })
		}
	}
	ph.mark("fetch")

	if ok && !fetchedAny && len(recs) == len(old) && len(listed) == len(m.Listed) {
		res.Mode, res.Records, res.NewestModified, res.SHA256 = "unchanged", m.Records, m.Newest, wm.SHA256
		if err := u.checkIntegrity(res.Name, wm, m.Newest, m.Records); err != nil {
			return fail(err)
		}
		return res
	}
	cpythonRanges(recs)
	var newest time.Time
	for _, r := range recs {
		if r.Modified.After(newest) {
			newest = r.Modified
		}
	}
	if err := u.checkIntegrity(res.Name, wm, newest, len(recs)); err != nil {
		return fail(err)
	}
	nm := ecoMeta{Records: len(recs), Newest: newest, Cursor: newest, Listed: listed}
	os.RemoveAll(dir + newSuffix)
	if err := writeCopy(dir+newSuffix, CPython, recs, nm); err != nil {
		os.RemoveAll(dir + newSuffix)
		return fail(err)
	}
	if err := swapIn(dir); err != nil {
		return fail(err)
	}
	ph.mark("write")
	h := sha256.New()
	for _, b := range bodies {
		h.Write(b)
	}
	res.Mode = "incremental"
	if !ok {
		res.Mode = "full"
	} else {
		sort.Strings(changed)
		res.Changed = changed
	}
	res.RecordsChanged, res.Records, res.NewestModified, res.SHA256 = len(changed), len(recs), newest, hex.EncodeToString(h.Sum(nil))
	return res
}

// parseCPython reads a PSF-* or CVE-* record of the GIT ecosystem and files it under
// CPython: the affected entries with a GIT range on CPython's repository,
// their tags as versions. The commit ranges are dropped; cpythonRanges
// adds version ranges.
func parseCPython(body []byte) (*Record, error) {
	var raw Record
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalid, err)
	}
	if !cpythonIDRe.MatchString(raw.ID) {
		return nil, fmt.Errorf("%w: %q is not a PSF or CVE record", errInvalid, raw.ID)
	}
	r := raw
	r.Affected = nil
	for _, a := range raw.Affected {
		onRepo := false
		for _, rg := range a.Ranges {
			onRepo = onRepo || (rg.Type == "GIT" && strings.TrimSuffix(rg.Repo, ".git") == cpythonRepo)
		}
		if !onRepo || a.Package.Name != "" {
			continue
		}
		na := Affected{Package: Package{Ecosystem: CPython, Name: "python"}}
		for _, t := range a.Versions {
			if cpythonTagRe.MatchString(t) {
				na.Versions = append(na.Versions, strings.TrimPrefix(t, "v"))
			}
		}
		if len(na.Versions) > 0 {
			slices.Sort(na.Versions)
			na.Versions = slices.Compact(na.Versions)
			r.Affected = append(r.Affected, na)
		}
	}
	if len(r.Affected) == 0 {
		return nil, fmt.Errorf("%w: %s: no CPython release affected", errInvalid, r.ID)
	}
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errInvalid, r.ID, err)
	}
	return &r, nil
}

type pyver struct{ major, minor, patch int }

func (v pyver) String() string { return fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch) }

// finalRelease parses a final release (no a, b or rc).
func finalRelease(s string) (pyver, bool) {
	m := cpythonTagRe.FindStringSubmatch(s)
	if m == nil || m[4] != "" {
		return pyver{}, false
	}
	var v pyver
	v.major, _ = strconv.Atoi(m[1])
	v.minor, _ = strconv.Atoi(m[2])
	v.patch, _ = strconv.Atoi(m[3])
	return v, true
}

// cpythonRanges gives each record one range per release line it affects
// (3.12, 3.13…), from its first to its last affected final release. The
// range is fixed at the next final release of that line that some record
// lists: the records together name the releases OSV knew of. When there is
// none (the fix is not released, or the line gets no more releases), the
// range ends at the last affected release, without a fix.
func cpythonRanges(recs map[string]*Record) {
	known := map[[2]int][]int{}
	for _, r := range recs {
		for _, a := range r.Affected {
			for _, s := range a.Versions {
				if v, ok := finalRelease(s); ok {
					k := [2]int{v.major, v.minor}
					known[k] = append(known[k], v.patch)
				}
			}
		}
	}
	for k := range known {
		slices.Sort(known[k])
		known[k] = slices.Compact(known[k])
	}
	for _, r := range recs {
		for i := range r.Affected {
			a := &r.Affected[i]
			lines := map[[2]int][2]int{} // line → lowest and highest affected patch
			for _, s := range a.Versions {
				v, ok := finalRelease(s)
				if !ok {
					continue
				}
				k := [2]int{v.major, v.minor}
				lh, seen := lines[k]
				if !seen {
					lh = [2]int{v.patch, v.patch}
				}
				lh[0], lh[1] = min(lh[0], v.patch), max(lh[1], v.patch)
				lines[k] = lh
			}
			keys := make([][2]int, 0, len(lines))
			for k := range lines {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(x, y int) bool {
				return keys[x][0] < keys[y][0] || keys[x][0] == keys[y][0] && keys[x][1] < keys[y][1]
			})
			a.Ranges = nil
			for _, k := range keys {
				lh := lines[k]
				evs := []Event{{Introduced: pyver{k[0], k[1], lh[0]}.String()}}
				fixed := -1
				for _, p := range known[k] {
					if p > lh[1] && !slices.Contains(a.Versions, pyver{k[0], k[1], p}.String()) {
						fixed = p
						break
					}
				}
				if fixed >= 0 {
					evs = append(evs, Event{Fixed: pyver{k[0], k[1], fixed}.String()})
				} else {
					evs = append(evs, Event{LastAffected: pyver{k[0], k[1], lh[1]}.String()})
				}
				a.Ranges = append(a.Ranges, Range{Type: "ECOSYSTEM", Events: evs})
			}
		}
	}
}
