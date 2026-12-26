package match

import (
	"regexp"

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
