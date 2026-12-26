package advisories

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// VSMarketplace is the ecosystem of the extensions Microsoft removed from
// the VS Code Marketplace, from RemovedPackages.md of microsoft/vsmarketplace
// (MIT). Editor extensions are checked against it and against OSV's
// VSCode ecosystem, which carries only malicious ones.
const (
	VSCode                  = "VSCode"
	VSMarketplace           = "VSMarketplace"
	DefaultVSMarketplaceURL = "https://raw.githubusercontent.com/microsoft/vsmarketplace/main/RemovedPackages.md"
)

// OpenVSXEcosystem is how OSV names Open VSX's extensions; their records
// are kept in VSCode with OpenVSXPrefix before the name.
const (
	OpenVSXEcosystem = "VSCode:https://open-vsx.org"
	OpenVSXPrefix    = "open-vsx.org/"
)

// Companions are ecosystems checked together with another: an extension's
// inventory counts under VSCode, and its removals are under VSMarketplace.
var Companions = map[string][]string{VSCode: {VSMarketplace}}

func (u *Updater) syncVSMarketplace(ctx context.Context, wm watermark) Result {
	return u.syncFeed(ctx, wm, feed{name: "vsmarketplace", eco: VSMarketplace, url: u.VSMarketplaceURL, max: u.MaxVSMarketplace, parse: parseRemoved})
}

var (
	removedIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}\.[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	removedDateRe = regexp.MustCompile(`^([0-9]{1,2})/([0-9]{1,2})/([0-9]{4})$`)
)

// Removal reasons that are malware. The others (impersonation, spam,
// untrustworthy, an owner's request…) are a warning.
var malwareWords = []string{"malware", "malicious", "typo-squatting", "typosquatting"}

// parseRemoved reads the table of RemovedPackages.md: | publisher.name |
// M/D/YYYY | reason |. A row that does not fit is skipped. A file with
// under half the rows of the copy is rejected: the list only grows.
func parseRemoved(body []byte, old map[string]*Record) (map[string]*Record, int, error) {
	recs, skipped := map[string]*Record{}, 0
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if len(cells) != 3 || strings.HasPrefix(cells[0], "---") || strings.EqualFold(cells[0], "Extension Identifier") {
			if len(cells) != 3 {
				skipped++
			}
			continue
		}
		r, ok := removedRecord(cells[0], cells[1], cells[2])
		if !ok {
			skipped++
			continue
		}
		// A listing repeated: keep the first, the newest.
		if _, dup := recs[r.ID]; !dup {
			recs[r.ID] = r
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	if len(recs) == 0 {
		return nil, 0, fmt.Errorf("%w: no removed extensions in the file", ErrRejected)
	}
	if len(old) > 0 && len(recs) < len(old)/2 {
		return nil, 0, fmt.Errorf("%w: %d removed extensions, the copy has %d", ErrRejected, len(recs), len(old))
	}
	return recs, skipped, nil
}

func removedRecord(id, date, reason string) (*Record, bool) {
	if !removedIDRe.MatchString(id) || len(reason) > 64 {
		return nil, false
	}
	m := removedDateRe.FindStringSubmatch(date)
	if m == nil {
		return nil, false
	}
	t, err := time.Parse("1/2/2006", m[1]+"/"+m[2]+"/"+m[3])
	if err != nil {
		return nil, false
	}
	key := strings.ToLower(id)
	r := &Record{ID: "VSM-" + key, Published: t}
	for _, w := range malwareWords {
		if strings.Contains(strings.ToLower(reason), w) {
			r.ID = "MAL-VSM-" + key
			break
		}
	}
	r.Affected = []Affected{{Package: Package{Ecosystem: VSMarketplace, Name: id},
		Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}}}}}}
	return r, true
}
