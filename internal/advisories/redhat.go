package advisories

// Red Hat's OVAL with what it has not patched: Rocky Linux and
// AlmaLinux rebuild its packages, and their errata only list what is fixed.
// Every state without a fix counts, as Ubuntu's: affected, deferred, will
// not fix, out of support and under investigation.

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DefaultRedHatOVALBase serves RHEL9/rhel-9-including-unpatched.oval.xml.bz2.
const DefaultRedHatOVALBase = "https://security.access.redhat.com/data/oval/v2"

// maxRedHatOVAL is the most the file may take once decompressed: RHEL 9's
// took 767 MB on 2026-12-21. One definition is at most maxRedHatDef.
const (
	maxRedHatOVAL = 2 << 30
	maxRedHatDef  = 16 << 20
)

func (u *Updater) syncRedHat(ctx context.Context, eco string, wm watermark) Result {
	rel := strings.TrimPrefix(eco, "Red Hat CVE:")
	total := 0
	return u.syncFeed(ctx, wm, feed{
		name: pendingSource(eco), eco: eco, max: u.MaxOVAL,
		url: u.RedHatOVALBase + "/RHEL" + rel + "/rhel-" + rel + "-including-unpatched.oval.xml.bz2",
		parse: func(body []byte, _ map[string]*Record) (map[string]*Record, int, error) {
			r, stop := unbzip(body)
			defer stop()
			recs, n, skipped, err := parseRedHatOVAL(eco, r)
			total = n
			return recs, skipped, err
		},
		count:     func() int { return total },
		streamOld: true,
	})
}

type redHatDefinition struct {
	Title    string `xml:"title"`
	Advisory struct {
		Severity string `xml:"severity"`
		CVE      []struct {
			ID     string `xml:",chardata"`
			CVSS3  string `xml:"cvss3,attr"` // 7.8/CVSS:3.1/AV:L…
			CVSS4  string `xml:"cvss4,attr"`
			Public string `xml:"public,attr"` // 20150205
		} `xml:"cve"`
		Affected struct {
			Resolution []struct {
				Component []string `xml:"component"`
			} `xml:"resolution"`
		} `xml:"affected"`
	} `xml:"advisory"`
}

var redHatSeverity = map[string]string{"low": "LOW", "moderate": "MODERATE", "important": "HIGH", "critical": "CRITICAL"}

// The kernel's package with its code, by flavour, and the others built from
// its source: a server has five or six of them, all with the same CVEs.
var (
	kernelCoreRe = regexp.MustCompile(`^kernel(-[a-z0-9]+){0,3}-core$`)
	kernelSubRe  = regexp.MustCompile(`^(kernel(-.*)?|bpftool|perf|python3-perf|libperf(-devel)?|rtla|rv)$`)
)

// redHatPackages are the packages of a definition, sorted. Those of a
// module ("nodejs:22/npm") are left out: the server's list of packages does
// not say which stream each comes from. ok is false for an invalid name.
func redHatPackages(d *redHatDefinition) (names []string, ok bool) {
	ok = true
	for _, r := range d.Advisory.Affected.Resolution {
		for _, c := range r.Component {
			switch c = strings.TrimSpace(c); {
			case strings.ContainsAny(c, "/:"):
			case nameRe.MatchString(c):
				names = append(names, c)
			default:
				ok = false
			}
		}
	}
	core := func(n string) bool { return kernelCoreRe.MatchString(n) && !strings.HasSuffix(n, "-modules-core") }
	if slices.ContainsFunc(names, core) {
		names = slices.DeleteFunc(names, func(n string) bool { return kernelSubRe.MatchString(n) && !core(n) })
	}
	slices.Sort(names)
	return slices.Compact(names), ok
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,199}$`)

// parseRedHatOVAL returns the CVEs with a package without a fix, how many
// the file lists and how many could not be read. The file is most of a
// gigabyte of criteria that are not needed, so only the metadata of each
// definition goes through the XML decoder.
func parseRedHatOVAL(eco string, r io.Reader) (map[string]*Record, int, int, error) {
	rel := strings.TrimPrefix(eco, "Red Hat CVE:")
	platform := []byte(":redhat:enterprise_linux:" + rel)
	recs, lists := map[string]*Record{}, pendingLists{}
	total, skipped, ours := 0, 0, 0
	lr := &io.LimitedReader{R: r, N: maxRedHatOVAL + 1}
	err := eachDefinition(lr, func(def []byte) {
		if !bytes.Contains(def[:bytes.IndexByte(def, '>')+1], []byte(`class="vulnerability"`)) {
			return
		}
		total++
		if bytes.Contains(def, platform) {
			ours++
		}
		a, b := bytes.Index(def, []byte("<metadata>")), bytes.Index(def, []byte("</metadata>"))
		if a < 0 || b < a {
			skipped++
			return
		}
		meta := def[a : b+len("</metadata>")]
		if !bytes.Contains(meta, []byte("<resolution")) {
			return // fixed, or not affected
		}
		var d redHatDefinition
		if xml.Unmarshal(meta, &d) != nil || len(d.Advisory.CVE) == 0 {
			skipped++
			return
		}
		names, ok := redHatPackages(&d)
		if !ok {
			skipped++
		}
		if len(names) == 0 {
			return
		}
		for _, c := range d.Advisory.CVE {
			rec := &Record{ID: strings.TrimSpace(c.ID), Modified: time.Unix(0, 0), Affected: lists.of(eco, names)}
			if t, err := time.Parse("20060102", c.Public); err == nil {
				rec.Published = t
			}
			rec.DatabaseSpecific.Severity = redHatSeverity[strings.ToLower(d.Advisory.Severity)]
			for _, v := range []string{c.CVSS4, c.CVSS3} {
				_, vector, _ := strings.Cut(v, "/")
				rec.addCVSS(vector)
			}
			if !cveRe.MatchString(rec.ID) || rec.validate() != nil {
				skipped++
				continue
			}
			if old := recs[rec.ID]; old != nil {
				rec.Affected = mergeAffected(old.Affected, rec.Affected)
			}
			recs[rec.ID] = rec
		}
	})
	switch {
	case err != nil && lr.N <= 0:
		return nil, 0, 0, fmt.Errorf("%w: over %d bytes decompressed", ErrRejected, maxRedHatOVAL)
	case err != nil:
		return nil, 0, 0, err
	case total == 0:
		return nil, 0, 0, fmt.Errorf("%w: no CVEs", ErrRejected)
	case ours == 0:
		return nil, 0, 0, fmt.Errorf("%w: not for version %s", ErrRejected, rel)
	}
	return recs, total, skipped, nil
}

// eachDefinition gives each <definition …>…</definition> to f, whose bytes
// are only valid during the call, up to </definitions>.
func eachDefinition(r io.Reader, f func([]byte)) error {
	open, end, last := []byte("<definition "), []byte("</definition>"), []byte("</definitions>")
	buf := make([]byte, 0, 4<<20)
	from := 0 // before it there is no whole definition
	for {
		// Everything whole in the buffer.
		for {
			rest := buf[from:]
			b := bytes.Index(rest, end)
			if b < 0 {
				if bytes.Contains(rest, last) {
					return nil
				}
				break
			}
			if a := bytes.Index(rest[:b], open); a >= 0 {
				f(rest[a : b+len(end)])
			} else {
				return errors.New("a definition ends without starting")
			}
			from += b + len(end)
		}
		n := copy(buf[:cap(buf)], buf[from:])
		buf, from = buf[:n], 0
		if n > maxRedHatDef {
			return fmt.Errorf("%w: a definition over %d bytes", ErrRejected, maxRedHatDef)
		}
		if n == cap(buf) {
			buf = slices.Grow(buf, cap(buf))
		}
		m, err := io.ReadAtLeast(r, buf[n:cap(buf)], 1)
		buf = buf[:n+m]
		if err == io.EOF {
			return io.ErrUnexpectedEOF // no </definitions>: cut short
		}
		if err != nil {
			return err
		}
	}
}
