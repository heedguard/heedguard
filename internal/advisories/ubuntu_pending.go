package advisories

// Ubuntu's notices (USN) exist once a fix is out, so the CVEs Canonical has
// not fixed yet come from its other OVAL file, the one per CVE.
// Only what has no fix is kept, in a copy of its own ("Ubuntu
// CVE:noble") that fills the gaps of the release's notices, as AlmaLinux
// does for Rocky Linux: for a package, a CVE named by one of its notices is
// the notice's.
//
// The file says the same, "might be affected and may need fixing", of what
// Canonical confirmed and of what it still evaluates.

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

func (u *Updater) syncUbuntuPending(ctx context.Context, eco string, wm watermark) Result {
	codename := strings.TrimPrefix(eco, "Ubuntu CVE:")
	total := 0
	return u.syncFeed(ctx, wm, feed{
		name: pendingSource(eco), eco: eco, max: u.MaxOVAL,
		url: u.UbuntuOVALBase + "/com.ubuntu." + codename + ".cve.oval.xml.bz2",
		parse: func(body []byte, _ map[string]*Record) (map[string]*Record, int, error) {
			r, stop := unbzip(body)
			defer stop()
			recs, n, skipped, err := parsePendingOVAL(eco, codename, r)
			total = n
			return recs, skipped, err
		},
		// One kernel notice fixes hundreds of CVEs at once: what must not
		// drop is how many the file lists, not how many are pending.
		count:     func() int { return total },
		streamOld: true,
	})
}

// pendingDef is what is kept of a CVE's definition until the tests it
// names, which come later in the file, are read.
type pendingDef struct {
	rec     *Record
	singles []string    // tests that stand alone: a package or a kernel
	pairs   [][2]string // a kernel and the version that fixes it
}

// split sorts the tests of a definition, and says whether its shape is one
// of those known.
func (c *ovalCriteria) split(d *pendingDef, intern func(string) string) bool {
	and := !strings.EqualFold(c.Operator, "OR")
	switch {
	case and && len(c.Criteria) == 0 && len(c.Criterion) == 2:
		d.pairs = append(d.pairs, [2]string{intern(c.Criterion[0].TestRef), intern(c.Criterion[1].TestRef)})
		return true
	case and && len(c.Criteria)+len(c.Criterion) > 1:
		return false
	}
	for _, t := range c.Criterion {
		d.singles = append(d.singles, intern(t.TestRef))
	}
	for i := range c.Criteria {
		if !c.Criteria[i].split(d, intern) {
			return false
		}
	}
	return true
}

// parsePendingOVAL reads one release's OVAL of CVEs and returns those with
// a package or a kernel without a fix, how many the file lists and how many
// could not be read. A file for another release, or without any CVE, is
// rejected whole.
func parsePendingOVAL(eco, codename string, r io.Reader) (map[string]*Record, int, int, error) {
	seen := map[string]string{}
	intern := func(s string) string {
		if v, ok := seen[s]; ok {
			return v
		}
		seen[s] = s
		return s
	}
	var defs []pendingDef
	total, skipped := 0, 0
	doc, err := readOVAL(codename, r, func(d *ovalDefinition) {
		if d.Class != "vulnerability" {
			return
		}
		total++
		p := pendingDef{rec: pendingRecord(d)}
		if p.rec == nil || !d.Criteria.split(&p, intern) {
			skipped++
			return
		}
		if len(p.singles) > 0 {
			defs = append(defs, p)
		} // else every kernel it names has its fix
	})
	if err != nil {
		return nil, 0, 0, err
	}
	if total == 0 {
		return nil, 0, 0, fmt.Errorf("%w: no CVEs", ErrRejected)
	}
	recs := map[string]*Record{}
	lists := pendingLists{}
	for _, d := range defs {
		names, ok := doc.pending(d)
		if !ok {
			skipped++
		}
		if len(names) == 0 {
			continue // everything it names is fixed
		}
		d.rec.Affected = lists.of(eco, names)
		if old := recs[d.rec.ID]; old != nil {
			d.rec.Affected = mergeAffected(old.Affected, d.rec.Affected)
		}
		d.rec.Modified = time.Unix(0, 0) // syncFeed sets it
		if d.rec.validate() != nil {
			skipped++
			continue
		}
		recs[d.rec.ID] = d.rec
	}
	return recs, total, skipped, nil
}

// pendingRecord is a CVE without its packages, or nil.
func pendingRecord(d *ovalDefinition) *Record {
	r := &Record{}
	for _, ref := range d.Metadata.References {
		if ref.Source == "CVE" && r.ID == "" {
			r.ID = ref.RefID
		}
	}
	if !cveRe.MatchString(r.ID) {
		return nil
	}
	adv := d.Metadata.Advisory
	if t, err := time.Parse(time.RFC3339, adv.PublicDate); err == nil {
		r.Published = t.UTC()
	}
	r.DatabaseSpecific.Severity = ubuntuSeverity[strings.ToLower(adv.Severity)]
	for _, c := range adv.CVE {
		r.addCVSS(c.Vector)
	}
	return r
}

// pending are the binary packages and running kernels a definition leaves
// without a fix, sorted; ok is false when part of it could not be read.
func (o *ovalDoc) pending(d pendingDef) (names []string, ok bool) {
	ok = true
	for _, p := range d.pairs {
		a, b := p[0], p[1]
		if _, is := o.kernel.unameTests[b]; is {
			a, b = b, a
		}
		_, isUname := o.kernel.unameTests[a]
		_, isVar := o.kernel.varTests[b]
		ok = ok && isUname && isVar // a kernel with its fix
	}
	add := func(n string) {
		if n = strings.TrimSpace(n); debNameRe.MatchString(n) {
			names = append(names, n)
		} else {
			ok = false
		}
	}
	for _, ref := range d.singles {
		if state, is := o.kernel.unameTests[ref]; is {
			line, flavours, good := kernelVariants(o.kernel.unameStates[state])
			ok = ok && good
			for _, f := range flavours {
				add(kernelPackage(line, f))
			}
			continue
		}
		t, is := o.tests[ref]
		if !is {
			ok = false
			continue
		}
		if t.State.Ref != "" {
			continue // the version that fixes it
		}
		obj, is := o.objects[t.Object.Ref]
		switch {
		case !is:
			ok = false
		case obj.Name.VarRef != "":
			for _, n := range o.vars[obj.Name.VarRef] {
				add(n)
			}
		default:
			add(obj.Name.Value)
		}
	}
	slices.Sort(names)
	return slices.Compact(names), ok
}
