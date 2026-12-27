package match

import (
	"regexp"
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/advisories"
)

// Malicious says whether a record reports an installed version as malware.
// A MAL- record does for all it affects. An advisory that
// GitHub reviewed and marks as embedded malicious code does when the entry
// that affects the version is about the malicious releases themselves, and
// not about every release that could have pulled someone else's malware in.
func Malicious(r *advisories.Record, eco, name, installed string) bool {
	if r.Malicious() {
		return true
	}
	if !r.MarkedMalware() {
		return false
	}
	v, err := parseVersion(eco, installed)
	if err != nil {
		return false
	}
	key := advisories.Normalize(eco, name)
	for _, a := range r.Affected {
		if a.Package.Ecosystem != eco || advisories.Normalize(eco, a.Package.Name) != key || !malwareEntry(a) {
			continue
		}
		if in, _ := entryAffects(a, eco, installed, v); in {
			return true
		}
	}
	return false
}

// malwareEntry tells the entries of malicious releases by their shape: no
// fixed version, one version listed, or a range that starts at a release and
// is fixed within its major.minor. Measured over every OSV advisory with the
// mark on 2026-12-24: 546 of 555 entries pass.
func malwareEntry(a advisories.Affected) bool {
	fixed, narrow, line := false, true, ""
	for _, rg := range a.Ranges {
		if rg.Type == "GIT" {
			continue
		}
		for _, e := range rg.Events {
			v := e.Introduced
			if e.Fixed != "" {
				fixed, v = true, e.Fixed
			}
			if v == "" {
				continue
			}
			l := minorRe.FindString(v)
			if v == "0" || l == "" || line != "" && l != line {
				narrow = false
			}
			line = l
		}
	}
	return !fixed || len(a.Versions) == 1 || narrow
}

var minorRe = regexp.MustCompile(`^\d+\.\d+`)

// named are the versions that the malware reports of an installed version
// list, sorted, when it is not one of them: they only include it with a
// range of every version, which often comes from another source merged in,
// and then the installed one may be clean. It is empty when any report lists
// the version, reaches it with a narrower range, or lists none.
func named(reports []*advisories.Record, eco, key, installed string) []string {
	v, err := parseVersion(eco, installed)
	if err != nil {
		return nil
	}
	var out []string
	for _, r := range reports {
		n := len(out)
		for _, a := range r.Affected {
			if a.Package.Ecosystem != eco || advisories.Normalize(eco, a.Package.Name) != key {
				continue
			}
			in, err := entryAffects(a, eco, installed, v)
			if err != nil {
				return nil
			}
			if in && !everyVersion(a) {
				return nil
			}
			for _, lv := range a.Versions {
				if !validVersion(eco, lv) {
					continue
				}
				if c, err := v.cmp(lv); err != nil || c == 0 {
					return nil
				}
				out = append(out, lv)
			}
		}
		if len(out) == n {
			return nil
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		if c, err := Compare(eco, a, b); err == nil && c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	return slices.Compact(out)
}

// everyVersion reports whether an entry's ranges all start at 0 and never
// end.
func everyVersion(a advisories.Affected) bool {
	return !slices.ContainsFunc(a.Ranges, func(rg advisories.Range) bool {
		return rg.Type != "GIT" && (len(rg.Events) != 1 || rg.Events[0].Introduced != "0")
	})
}
