package advisories

// CVEs a distribution has not fixed yet. Debian's
// records in OSV have them. The others publish an advisory once the fix is
// out, so theirs come from a second source, each kept in a copy of its own
// that fills the gaps of the release: Canonical's OVAL of CVEs ("Ubuntu
// CVE:noble"), Red Hat's OVAL for Rocky Linux and AlmaLinux ("Red Hat
// CVE:9") and Alpine's security tracker ("Alpine CVE:v3.22"). For a
// package, a CVE one of its advisories names is the advisory's.

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/bzip2"
	"context"
	"io"
	"regexp"
	"strings"
)

var pendingRe = regexp.MustCompile(`^(?:Ubuntu CVE:[a-z]{3,20}|Red Hat CVE:[89]|Alpine CVE:v[0-9]{1,2}\.[0-9]{1,2})$`)

// PendingEcosystem is where the CVEs without a fix of a release are kept:
// "Ubuntu CVE:noble" for "Ubuntu:noble". Debian needs none, and Red Hat
// publishes no OVAL for its version 10 (checked 2026-12-21).
func PendingEcosystem(release string) (string, bool) {
	base, rel, _ := strings.Cut(release, ":")
	if base == "Rocky Linux" || base == "AlmaLinux" {
		base = "Red Hat"
	}
	eco := base + " CVE:" + rel
	return eco, isPending(eco)
}

func isPending(eco string) bool { return pendingRe.MatchString(eco) }

// pendingReleases are the releases a copy of CVEs without a fix is of.
func pendingReleases(eco string) []string {
	if !isPending(eco) {
		return nil
	}
	if rel, ok := strings.CutPrefix(eco, "Red Hat CVE:"); ok {
		return []string{"AlmaLinux:" + rel, "Rocky Linux:" + rel}
	}
	return []string{strings.Replace(eco, " CVE:", ":", 1)}
}

// PendingBy is who says that a CVE of a release has no fix, or "" for what
// is not a release of a distribution.
func PendingBy(eco string) string {
	if _, ok := UbuntuRelease(eco); ok {
		return "Ubuntu"
	}
	switch base, _ := DistroRelease(eco); base {
	case "Rocky Linux", "AlmaLinux":
		return "Red Hat"
	default:
		return base
	}
}

// pendingSource is the name of a copy's source in the state and the log:
// "cve-Ubuntu:noble". PendingOfSource undoes it.
func pendingSource(eco string) string { return "cve-" + strings.Replace(eco, " CVE:", ":", 1) }

// PendingOfSource is the ecosystem of an update source's name.
func PendingOfSource(name string) (string, bool) {
	release, ok := strings.CutPrefix(name, "cve-")
	eco := strings.Replace(release, ":", " CVE:", 1)
	return eco, ok && isPending(eco)
}

func (u *Updater) syncPending(ctx context.Context, eco string, wm watermark) Result {
	switch base, _, _ := strings.Cut(eco, " CVE:"); base {
	case "Red Hat":
		return u.syncRedHat(ctx, eco, wm)
	case "Alpine":
		return u.syncAlpineTracker(ctx, eco, wm)
	default:
		return u.syncUbuntuPending(ctx, eco, wm)
	}
}

// unbzip decompresses in its own goroutine: it is half the time of reading
// these files. stop ends it when the reader is left early.
func unbzip(body []byte) (r io.Reader, stop func()) {
	pr, pw := io.Pipe()
	go func() {
		w := bufio.NewWriterSize(pw, 1<<20)
		_, err := io.Copy(w, bzip2.NewReader(bytes.NewReader(body)))
		pw.CloseWithError(cmp.Or(err, w.Flush()))
	}()
	return bufio.NewReaderSize(pr, 1<<20), func() { pr.Close() }
}

// pendingLists are the lists of packages without a fix, by their names:
// thousands of CVEs name the same ones, and share the list.
type pendingLists map[string][]Affected

var everyVersion = []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}}}}

func (l pendingLists) of(eco string, names []string) []Affected {
	key := strings.Join(names, " ")
	if l[key] == nil {
		for _, n := range names {
			l[key] = append(l[key], Affected{Package: Package{Ecosystem: eco, Name: n}, Ranges: everyVersion})
		}
	}
	return l[key]
}

// addCVSS adds a CVSS vector of version 3 or 4; anything else is left out.
func (r *Record) addCVSS(vector string) {
	switch {
	case strings.HasPrefix(vector, "CVSS:4."):
		r.Severity = append(r.Severity, Severity{Type: "CVSS_V4", Score: vector})
	case strings.HasPrefix(vector, "CVSS:3."):
		r.Severity = append(r.Severity, Severity{Type: "CVSS_V3", Score: vector})
	}
}

// pendingFor returns the CVEs of other, the copy of CVEs without a fix of
// release eco, that no advisory of own names for the package.
func pendingFor(eco, from, name string, own, other []*Record) []*Record {
	covered := map[string]bool{}
	for _, r := range own {
		for _, a := range r.Aliases {
			covered[a] = true
		}
		covered[strings.TrimPrefix(r.ID, "ALPINE-")] = true // ALPINE-CVE-2026-1
	}
	key := Normalize(eco, name)
	var out []*Record
	for _, r := range other {
		if covered[r.ID] {
			continue
		}
		c := *r
		c.Affected = nil
		for _, a := range r.Affected {
			if a.Package.Ecosystem == from && Normalize(from, a.Package.Name) == key {
				a.Package.Ecosystem = eco
				c.Affected = append(c.Affected, a)
			}
		}
		if len(c.Affected) > 0 {
			out = append(out, &c)
		}
	}
	return out
}
