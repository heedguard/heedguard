package advisories

import (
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
	"time"

	"github.com/heedguard/heedguard/internal/store"
)

// KEVEntry is the part of a CISA KEV entry the engine keeps.
type KEVEntry struct {
	CVE        string `json:"cve"`
	DateAdded  string `json:"date_added"`           // YYYY-MM-DD
	Ransomware bool   `json:"ransomware,omitempty"` // knownRansomwareCampaignUse is "Known"
}

type kevCache struct {
	DateReleased time.Time  `json:"date_released"`
	Entries      []KEVEntry `json:"entries"`
}

type kevMeta struct {
	LastModified string `json:"last_modified,omitempty"`
}

var (
	cveRe  = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)
	dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// syncKEV downloads the KEV catalog when it changed. CISA ignores
// If-None-Match but honours If-Modified-Since.
func (u *Updater) syncKEV(ctx context.Context, wm watermark) (res Result) {
	res = Result{Name: "kev"}
	c := &counter{}
	defer func() { res.Bytes = c.n }()
	fail := func(err error) Result {
		res.Mode, res.Err = "error", err
		if errors.Is(err, ErrRejected) {
			res.Mode = "rejected"
		}
		return res
	}

	dir := filepath.Join(u.dir, kevDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail(err)
	}
	var meta kevMeta
	var old kevCache
	haveCopy := readGz(filepath.Join(dir, kevFile), &old) == nil
	if b, err := os.ReadFile(filepath.Join(dir, metaFile)); err == nil && haveCopy {
		json.Unmarshal(b, &meta)
	}

	hdr := map[string]string{}
	if meta.LastModified != "" {
		hdr["If-Modified-Since"] = meta.LastModified
	}
	resp, err := u.get(ctx, u.KEVURL, hdr)
	if err != nil {
		return fail(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		res.Mode, res.Records, res.NewestModified, res.SHA256 = "unchanged", len(old.Entries), old.DateReleased, wm.SHA256
		if err := u.checkIntegrity(res.Name, wm, old.DateReleased, len(old.Entries)); err != nil {
			return fail(err)
		}
		return res
	}
	if resp.StatusCode != http.StatusOK {
		return fail(fmt.Errorf("KEV: HTTP %d", resp.StatusCode))
	}
	// net/http undoes the transfer gzip; the limit applies to what it yields.
	raw, err := io.ReadAll(io.LimitReader(countingReader{resp.Body, c}, u.MaxKEV+1))
	if err != nil {
		return fail(err)
	}
	if int64(len(raw)) > u.MaxKEV {
		return fail(fmt.Errorf("KEV: over %d bytes", u.MaxKEV))
	}
	var doc struct {
		DateReleased    time.Time `json:"dateReleased"`
		Count           int       `json:"count"`
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			DateAdded  string `json:"dateAdded"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fail(fmt.Errorf("KEV: %w", err))
	}
	if doc.DateReleased.IsZero() || doc.Count != len(doc.Vulnerabilities) {
		return fail(fmt.Errorf("%w: KEV says %d entries and has %d", ErrRejected, doc.Count, len(doc.Vulnerabilities)))
	}
	k := kevCache{DateReleased: doc.DateReleased}
	for _, v := range doc.Vulnerabilities {
		if !cveRe.MatchString(v.CVE) || !dateRe.MatchString(v.DateAdded) {
			res.RecordsSkipped++
			continue
		}
		k.Entries = append(k.Entries, KEVEntry{CVE: v.CVE, DateAdded: v.DateAdded, Ransomware: v.Ransomware == "Known"})
	}
	if err := u.checkIntegrity(res.Name, wm, k.DateReleased, len(k.Entries)); err != nil {
		return fail(err)
	}
	if err := writeGz(filepath.Join(dir, kevFile), k); err != nil {
		return fail(err)
	}
	mb, _ := json.Marshal(kevMeta{LastModified: resp.Header.Get("Last-Modified")})
	if err := store.WriteAtomic(filepath.Join(dir, metaFile), mb); err != nil {
		return fail(err)
	}
	sum := sha256.Sum256(raw)
	res.Mode, res.Records, res.RecordsChanged = "full", len(k.Entries), len(k.Entries)-len(old.Entries)
	if res.RecordsChanged < 0 {
		res.RecordsChanged = 0
	}
	res.NewestModified, res.SHA256 = k.DateReleased, hex.EncodeToString(sum[:])
	return res
}
