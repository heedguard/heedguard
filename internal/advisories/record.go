// Package advisories keeps a local copy of the advisory sources (OSV per
// ecosystem and CISA KEV) and answers which advisories name a package
// ("Actualización incremental").
//
// The first update of an ecosystem downloads its whole dump; later ones read
// the top of OSV's change index (modified_id.csv) with range requests and
// fetch only the records that changed. Every download is validated before it
// is used and checked against the watermarks in state.json: the
// newest date and the record count never go back.
//
// The cache lives in Caches/HeedGuard/advisories, has its own format version
// and is rebuilt from scratch when that version changes. Matching versions is
// not done here.
package advisories

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Record is the part of an OSV record the engine keeps. Free text
// (summary, details, references) is dropped: it is not needed to match or
// rank, and it is the part most likely to carry hostile content.
type Record struct {
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
	Published time.Time  `json:"published,omitzero"`
	Withdrawn *time.Time `json:"withdrawn,omitempty"`
	Aliases   []string   `json:"aliases,omitempty"`
	// Upstream are the IDs a distribution's record derives from: a DSA's
	// CVEs. parseRecord turns them into aliases for distribution records,
	// so a DSA and its CVEs are one finding; never stored.
	Upstream         []string   `json:"upstream,omitempty"`
	Severity         []Severity `json:"severity,omitempty"`
	Affected         []Affected `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity,omitempty"` // GHSA: LOW, MODERATE, HIGH, CRITICAL
		// CWEs keeps EmbeddedMalware only, and Reviewed goes with it: they
		// tell malware that has no MAL- record.
		CWEs     cweList `json:"cwe_ids,omitempty"`
		Reviewed isTrue  `json:"github_reviewed,omitempty"`
	} `json:"database_specific,omitzero"`
}

// EmbeddedMalware is CWE-506, embedded malicious code.
const EmbeddedMalware = "CWE-506"

// cweList keeps EmbeddedMalware. Anything else a source puts there is left
// out without failing.
type cweList []string

func (l *cweList) UnmarshalJSON(b []byte) error {
	var v []any
	*l = nil
	if json.Unmarshal(b, &v) == nil && slices.Contains(v, any(EmbeddedMalware)) {
		*l = cweList{EmbeddedMalware}
	}
	return nil
}

// isTrue is a boolean that reads any other value as false.
type isTrue bool

func (t *isTrue) UnmarshalJSON(b []byte) error {
	*t = string(b) == "true"
	return nil
}

type Severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type Affected struct {
	Package  Package  `json:"package"`
	Ranges   []Range  `json:"ranges,omitempty"`
	Versions []string `json:"versions,omitempty"`
	// Specific is read from Debian's records only.
	Specific debianSpecific `json:"ecosystem_specific,omitzero"`
}

// Unimportant is the urgency of what Debian does not take for a security
// problem of its package: a tool nobody runs on untrusted data, or code
// that is not built.
const Unimportant = "unimportant"

// debianSpecific keeps that urgency. Other values, and what other
// ecosystems put there, are left out without failing.
type debianSpecific struct {
	Urgency string `json:"urgency,omitempty"`
}

func (s *debianSpecific) UnmarshalJSON(b []byte) error {
	var v struct {
		Urgency any `json:"urgency"`
	}
	if json.Unmarshal(b, &v) == nil && v.Urgency == Unimportant {
		s.Urgency = Unimportant
	}
	return nil
}

type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Purl      string `json:"purl,omitempty"`
}

type Range struct {
	Type   string  `json:"type"` // SEMVER, ECOSYSTEM, GIT
	Repo   string  `json:"repo,omitempty"`
	Events []Event `json:"events"`
}

// Event has exactly one field set.
type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Malicious reports whether the record is a malicious-package report: all it
// names is malicious.
func (r *Record) Malicious() bool { return strings.HasPrefix(r.ID, "MAL-") }

// MarkedMalware reports whether GitHub reviewed the record and marks it as
// embedded malicious code. Not every version it names has to be malicious:
// match.Malicious decides that for each one.
func (r *Record) MarkedMalware() bool {
	return bool(r.DatabaseSpecific.Reviewed) && len(r.DatabaseSpecific.CWEs) > 0
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

const maxText = 512 // package names, versions, scores, repos

var errInvalid = errors.New("invalid record")

// parseRecord decodes and validates one OSV record. Fields it does not know
// are ignored; fields it keeps must have the shape of the OSV schema.
func parseRecord(rd io.Reader) (*Record, error) {
	var r Record
	if err := json.NewDecoder(rd).Decode(&r); err != nil {
		return nil, fmt.Errorf("%w: %v", errInvalid, err)
	}
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", errInvalid, r.ID, err)
	}
	if len(r.Upstream) > 0 && slices.ContainsFunc(r.Affected, func(a Affected) bool {
		_, ok := DistroRelease(a.Package.Ecosystem)
		return ok
	}) {
		for _, u := range r.Upstream {
			if u != r.ID && idRe.MatchString(u) && !slices.Contains(r.Aliases, u) && len(r.Aliases) < 1000 {
				r.Aliases = append(r.Aliases, u)
			}
		}
	}
	r.Upstream = nil
	if len(r.DatabaseSpecific.CWEs) == 0 {
		r.DatabaseSpecific.Reviewed = false // of no use alone
	}
	for i, a := range r.Affected {
		// OSV files Open VSX's extensions in its VSCode dump under a
		// variant ecosystem. They are kept in VSCode, under the registry's
		// name: one publisher.name may belong to someone else on each.
		if a.Package.Ecosystem == OpenVSXEcosystem {
			r.Affected[i].Package.Ecosystem, r.Affected[i].Package.Name = VSCode, OpenVSXPrefix+a.Package.Name
		}
	}
	return &r, nil
}

func (r *Record) validate() error {
	if !idRe.MatchString(r.ID) {
		return fmt.Errorf("id %q", r.ID)
	}
	if r.Modified.IsZero() {
		return errors.New("no modified time")
	}
	for _, a := range r.Aliases {
		if !idRe.MatchString(a) {
			return fmt.Errorf("alias %q", a)
		}
	}
	for _, s := range r.Severity {
		if !text(s.Type) || !text(s.Score) {
			return errors.New("severity")
		}
	}
	if r.DatabaseSpecific.Severity != "" && !text(r.DatabaseSpecific.Severity) {
		return errors.New("database_specific.severity")
	}
	for _, a := range r.Affected {
		if a.Package.Name == "" || !text(a.Package.Name) || !text(a.Package.Ecosystem) || !text(a.Package.Purl) {
			return fmt.Errorf("affected package %q", a.Package.Name)
		}
		for _, v := range a.Versions {
			if !text(v) {
				return fmt.Errorf("version %q", v)
			}
		}
		for _, rg := range a.Ranges {
			switch rg.Type {
			case "SEMVER", "ECOSYSTEM", "GIT":
			default:
				return fmt.Errorf("range type %q", rg.Type)
			}
			if !text(rg.Repo) {
				return errors.New("range repo")
			}
			for _, e := range rg.Events {
				set := 0
				for _, v := range []string{e.Introduced, e.Fixed, e.LastAffected, e.Limit} {
					if v != "" {
						set++
						if !text(v) {
							return fmt.Errorf("event %q", v)
						}
					}
				}
				if set != 1 {
					return errors.New("event with other than one field")
				}
			}
		}
	}
	return nil
}

// text accepts short strings without control characters.
func text(s string) bool {
	if len(s) > maxText {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}

// Normalize returns the key a package is indexed under: PyPI names follow
// PEP 503 (lower case, runs of -, _ and . become one -); other ecosystems are
// compared as written.
func Normalize(ecosystem, name string) string {
	if ecosystem == VSCode || ecosystem == VSMarketplace {
		return strings.ToLower(name) // the Marketplace ignores case
	}
	if ecosystem != "PyPI" {
		return name
	}
	var b strings.Builder
	sep := false
	for _, c := range strings.ToLower(name) {
		if c == '-' || c == '_' || c == '.' {
			sep = true
			continue
		}
		if sep && b.Len() > 0 {
			b.WriteByte('-')
		}
		sep = false
		b.WriteRune(c)
	}
	return b.String()
}

// packages returns the index keys of the record within ecosystem eco.
func (r *Record) packages(eco string) []string {
	var out []string
	for _, a := range r.Affected {
		if a.Package.Ecosystem == eco {
			out = append(out, Normalize(eco, a.Package.Name))
		}
	}
	return out
}
