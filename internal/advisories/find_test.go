package advisories

import (
	"path/filepath"
	"slices"
	"testing"
)

// Find looks a record up by its ID or an alias, in any letter case and in
// every downloaded ecosystem (heedguard check).
func TestFind(t *testing.T) {
	cache := t.TempDir()
	rec := func(id, eco, name string, aliases ...string) *Record {
		r := &Record{ID: id, Aliases: aliases}
		r.Affected = []Affected{{}}
		r.Affected[0].Package.Ecosystem, r.Affected[0].Package.Name = eco, name
		return r
	}
	write := func(eco string, rs ...*Record) {
		m := map[string]*Record{}
		for _, r := range rs {
			m[r.ID] = r
		}
		if err := writeCopy(filepath.Join(cacheDir(cache), eco), eco, m, ecoMeta{}); err != nil {
			t.Fatal(err)
		}
	}
	write("npm", rec("GHSA-35jh-r3h4-6jhm", "npm", "lodash", "CVE-2021-23337"), rec("GHSA-aaaa-bbbb-cccc", "npm", "other"))
	write("RubyGems", rec("GHSA-fvqr-27wr-82fm", "RubyGems", "lodash-rails", "CVE-2021-23337"))
	write("PyPI", rec("PYSEC-2021-1", "PyPI", "x", "GHSA-35JH-R3H4-6JHM"))
	for id, want := range map[string][]string{
		"CVE-2021-23337":      {"RubyGems GHSA-fvqr-27wr-82fm", "npm GHSA-35jh-r3h4-6jhm"},
		"cve-2021-23337":      {"RubyGems GHSA-fvqr-27wr-82fm", "npm GHSA-35jh-r3h4-6jhm"},
		"ghsa-35jh-r3h4-6jhm": {"PyPI PYSEC-2021-1", "npm GHSA-35jh-r3h4-6jhm"},
		"pysec-2021-1":        {"PyPI PYSEC-2021-1"},
		"CVE-1999-0001":       nil,
	} {
		got, err := Open(cache).Find(id)
		if err != nil {
			t.Fatal(err)
		}
		var s []string
		for _, f := range got {
			s = append(s, f.Ecosystem+" "+f.Record.ID)
		}
		if !slices.Equal(s, want) {
			t.Errorf("%s: %v, want %v", id, s, want)
		}
	}
}
