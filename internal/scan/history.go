package scan

// The history: the packages that were on this Mac and are gone. An advisory
// that calls a release malicious often comes out after the release was
// uninstalled or updated, and its code may have run all the same. The
// activity log cannot say it: it keeps counts and a few names per scan.

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/walk"
)

const (
	// historyDays is how long a package stays after it was last seen, as
	// the activity log.
	historyDays = 90
	// MaxHistory bounds the entries; the oldest go first.
	MaxHistory = 100_000
	dayLayout  = "2006-01-02"
)

// remembered says whether the ecosystem is a registry anyone can publish
// malware to. Distributions, Homebrew and runtimes have no such advisories,
// so no server package is remembered.
func remembered(eco string) bool {
	return slices.Contains(advisories.Ecosystems, eco) || eco == advisories.VSMarketplace
}

// placeCmp orders packages as sortPackages does.
func placeCmp(x, y *Package) int {
	return cmp.Or(cmp.Compare(x.Ecosystem, y.Ecosystem), cmp.Compare(x.Name, y.Name), cmp.Compare(x.Version, y.Version),
		cmp.Compare(x.Machine, y.Machine), cmp.Compare(x.Path, y.Path))
}

// at returns the packages of in that are the same version at the same place.
func (in *Input) at(p *Package) []Package {
	i, ok := slices.BinarySearchFunc(in.Packages, p, func(a Package, b *Package) int { return placeCmp(&a, b) })
	if !ok {
		return nil
	}
	j := i
	for j < len(in.Packages) && placeCmp(&in.Packages[j], p) == 0 {
		j++
	}
	return in.Packages[i:j]
}

// remember compares a whole inventory with the last saved one: it dates
// each package from when it was first seen, and moves to the history those
// that are gone. It runs before the match, so that an advisory
// that arrives with the scan that misses the package finds it. It holds the
// store's lock, and doing it twice gives the same. readAt is when what is new
// was read: the scan's start, or now when only a part was read again. replaced
// are then the packages of the saved inventory that were read again, the only
// ones that may be gone; nil to look at all of it.
//
// A package that a finding already called malicious is not remembered: the
// user was told, and its finding resolves as uninstalled.
func (in *Input) remember(st *store.Store, prev *contract.Findings, replaced []Package, readAt, now time.Time) error {
	old, err := readHistory(st, nil)
	if err != nil {
		return err
	}
	told := map[locKey]bool{}
	if prev != nil {
		for _, f := range prev.Findings {
			if f.Kind != "malicious" {
				continue
			}
			for _, l := range f.Locations {
				if l.SeenUntil == "" {
					told[keyOf(l.Machine, l.Path, f.Ecosystem, f.Package, l.Version)] = true
				}
			}
		}
	}
	date := func(same []Package, since string) {
		for i := range same {
			if s := &same[i].Since; *s == "" || since != "" && since < *s {
				*s = since
			}
		}
	}
	var gone []Package
	known := map[locKey]int{}
	add := func(p Package) {
		k := keyOf("", p.Path, p.Ecosystem, p.Name, p.Version)
		if i, ok := known[k]; ok {
			gone[i].Since, gone[i].Until = min(gone[i].Since, p.Since), max(gone[i].Until, p.Until)
			return
		}
		known[k] = len(gone)
		gone = append(gone, p)
	}
	first := now.Local().AddDate(0, 0, -historyDays).Format(dayLayout)
	for _, p := range old {
		// Back where it was: it is installed, since the first time.
		if same := in.at(&p); len(same) > 0 {
			date(same, p.Since)
		} else if p.Until >= first && !walk.Within(p.Path, in.Excluded) {
			add(p)
		}
	}

	seen := in.ReadAt.Local().Format(dayLayout)
	saved := func(p Package) {
		if p.Machine != "" {
			return
		}
		if p.Since == "" {
			p.Since = seen // saved before packages were dated
		}
		if same := in.at(&p); len(same) > 0 {
			date(same, p.Since)
			return
		}
		// Read again on its own after that scan.
		until := max(seen, p.Since)
		if until < first || walk.Within(p.Path, in.Excluded) || told[keyOf(Local, p.Path, p.Ecosystem, p.Name, p.Version)] {
			return
		}
		add(Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Path: p.Path, Source: p.Source,
			Manager: p.Manager, Owner: p.Owner, Repo: p.Repo, Since: p.Since, Until: until})
	}
	if replaced == nil {
		err = read(st.Paths.Cache, func(h Input) bool { seen = h.ReadAt.Local().Format(dayLayout); return true }, func(eco, _, _, _ string) bool { return remembered(eco) }, saved)
		if err != nil {
			return err
		}
	}
	for _, p := range replaced {
		if remembered(p.Ecosystem) {
			saved(p)
		}
	}
	today := readAt.Local().Format(dayLayout)
	for i := range in.Packages {
		if p := &in.Packages[i]; p.Since == "" && p.Machine == "" && remembered(p.Ecosystem) {
			p.Since = today
		}
	}
	if len(gone) > MaxHistory {
		slices.SortStableFunc(gone, func(a, b Package) int { return cmp.Compare(b.Until, a.Until) })
		gone = slices.Clip(gone[:MaxHistory])
	}
	slices.SortFunc(gone, func(a, b Package) int { return placeCmp(&a, &b) })
	in.past, in.PastEcosystems = gone, nil
	for _, p := range gone {
		if !slices.Contains(in.PastEcosystems, p.Ecosystem) {
			in.PastEcosystems = append(in.PastEcosystems, p.Ecosystem)
		}
	}
	return writeHistory(st, gone)
}

// writeHistory replaces the history: a header line and one line per
// package, compressed.
func writeHistory(st *store.Store, ps []Package) error {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	enc := json.NewEncoder(zw)
	if err := enc.Encode(contract.Header{Kind: contract.KindHistory, SchemaVersion: contract.Versions[contract.KindHistory]}); err != nil {
		return err
	}
	for _, p := range ps {
		if err := enc.Encode(contract.HistoryEntry{Ecosystem: p.Ecosystem, Package: p.Name, Version: p.Version, Path: p.Path,
			Source: p.Source, Manager: p.Manager, Owner: p.Owner, Repo: p.Repo, SeenFrom: p.Since, SeenUntil: p.Until}); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return st.WriteFile(store.HistoryFile, b.Bytes())
}

// readHistory returns the packages of the history in scope, or all when it
// is nil; none when there is no file. A damaged file gives what could be
// read: it cannot be made again, and what is lost must not stop the scans.
// One of a newer version is an error, as for every file of the folder.
func readHistory(st *store.Store, scope *Scope) ([]Package, error) {
	data, err := st.ReadFile(store.HistoryFile, contract.MaxLargeFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, nil
	}
	sc := bufio.NewScanner(io.LimitReader(zr, 1<<30))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	if !sc.Scan() {
		return nil, nil
	}
	var h contract.Header
	if json.Unmarshal(sc.Bytes(), &h) != nil || h.Kind != contract.KindHistory {
		return nil, nil
	}
	if h.SchemaVersion > contract.Versions[contract.KindHistory] {
		return nil, fmt.Errorf("%s: %w", store.HistoryFile, store.ErrNewer)
	}
	var out []Package
	for sc.Scan() && len(out) < MaxHistory {
		var e contract.HistoryEntry
		if json.Unmarshal(sc.Bytes(), &e) != nil || !remembered(e.Ecosystem) || !isDay(e.SeenFrom) || !isDay(e.SeenUntil) {
			continue
		}
		if !scope.Has(e.Ecosystem, e.Package, e.Path, e.Version) {
			continue
		}
		out = append(out, Package{Ecosystem: e.Ecosystem, Name: e.Package, Version: e.Version, Path: e.Path, Source: e.Source,
			Manager: e.Manager, Owner: e.Owner, Repo: e.Repo, Since: e.SeenFrom, Until: e.SeenUntil})
	}
	return out, nil
}

func isDay(s string) bool {
	_, err := time.Parse(dayLayout, s)
	return err == nil
}

// recall loads the part of the history that a match of a part of the
// inventory is about.
func (in *Input) recall(st *store.Store) error {
	var err error
	in.past, err = readHistory(st, in.scope)
	return err
}

// pastInstalled indexes the history for the life cycle.
func (in *Input) pastInstalled() *findings.Installed {
	i := findings.NewInstalled()
	for _, p := range in.past {
		i.Add(in.Machine, p.Path, p.Ecosystem, p.Name, p.Version)
	}
	return i
}
