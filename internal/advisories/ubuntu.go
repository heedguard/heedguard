package advisories

// Ubuntu's advisories come from Canonical's OVAL of Ubuntu Security
// Notices, one file per release, licensed
// CC BY-SA 4.0 and only read here. Each USN becomes a record: the binary
// packages it fixes, each with the version that fixes it. A kernel notice
// tests the running kernel (uname -r) instead: each of its variants
// becomes a package named after the kernel line and flavour, which a
// server's running kernel is matched as (RunningKernel).

import (
	"bytes"
	"compress/bzip2"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultUbuntuOVALBase serves com.ubuntu.<codename>.usn.oval.xml.bz2.
const DefaultUbuntuOVALBase = "https://security-metadata.canonical.com/oval"

var ubuntuRe = regexp.MustCompile(`^Ubuntu:([a-z]{3,20})$`)

// UbuntuRelease says whether eco is an Ubuntu release ecosystem
// ("Ubuntu:noble"), and its codename.
func UbuntuRelease(eco string) (string, bool) {
	m := ubuntuRe.FindStringSubmatch(eco)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// maxOVAL is the most an OVAL file may take once decompressed; jammy's
// took 58 MB on 2026-12-12.
const maxOVAL = 512 << 20

func (u *Updater) syncUbuntu(ctx context.Context, eco string, wm watermark) Result {
	codename, _ := UbuntuRelease(eco)
	return u.syncFeed(ctx, wm, feed{
		name: "usn-" + eco, eco: eco, max: u.MaxOVAL, rev: 1,
		url: u.UbuntuOVALBase + "/com.ubuntu." + codename + ".usn.oval.xml.bz2",
		parse: func(body []byte, _ map[string]*Record) (map[string]*Record, int, error) {
			return parseOVAL(eco, codename, bzip2.NewReader(bytes.NewReader(body)))
		},
	})
}

type ovalDefinition struct {
	ID       string `xml:"id,attr"`
	Class    string `xml:"class,attr"`
	Metadata struct {
		Title      string `xml:"title"`
		References []struct {
			Source string `xml:"source,attr"`
			RefID  string `xml:"ref_id,attr"`
		} `xml:"reference"`
		Advisory struct {
			Severity string `xml:"severity"`
			Issued   struct {
				Date string `xml:"date,attr"`
			} `xml:"issued"`
			// The file of CVEs has these instead of issued.
			PublicDate string `xml:"public_date"`
			CVE        []struct {
				Vector string `xml:"cvss_vector,attr"`
				Score  string `xml:"cvss_score,attr"`
			} `xml:"cve"`
		} `xml:"advisory"`
	} `xml:"metadata"`
	Criteria ovalCriteria `xml:"criteria"`
}

type ovalCriteria struct {
	Operator  string         `xml:"operator,attr"`
	Criteria  []ovalCriteria `xml:"criteria"`
	Criterion []struct {
		TestRef string `xml:"test_ref,attr"`
	} `xml:"criterion"`
}

// kernelPairs are the (uname test, version test) pairs of a kernel
// notice: each AND of exactly one test of each kind.
func (c *ovalCriteria) kernelPairs(k *kernelTests, out [][2]string) [][2]string {
	if strings.EqualFold(c.Operator, "AND") && len(c.Criteria) == 0 && len(c.Criterion) == 2 {
		a, b := c.Criterion[0].TestRef, c.Criterion[1].TestRef
		if _, ok := k.unameTests[b]; ok {
			a, b = b, a
		}
		_, isUname := k.unameTests[a]
		_, isVar := k.varTests[b]
		if isUname && isVar {
			return append(out, [2]string{a, b})
		}
	}
	for i := range c.Criteria {
		out = c.Criteria[i].kernelPairs(k, out)
	}
	return out
}

// kernelTests are the parts of an OVAL file that test the running kernel.
type kernelTests struct {
	unameTests  map[string]string // test -> state
	unameStates map[string]string // state -> os_release pattern
	varTests    map[string]string // test -> state
	varStates   map[string]dpkgState
}

type unameTest struct {
	ID    string       `xml:"id,attr"`
	State ovalStateRef `xml:"state"`
}

type unameState struct {
	ID        string `xml:"id,attr"`
	OSRelease struct {
		Operation string `xml:"operation,attr"`
		Value     string `xml:",chardata"`
	} `xml:"os_release"`
}

type variableState struct {
	ID    string `xml:"id,attr"`
	Value struct {
		Datatype  string `xml:"datatype,attr"`
		Operation string `xml:"operation,attr"`
		Value     string `xml:",chardata"`
	} `xml:"value"`
}

// kernelPatternRe is Canonical's pattern for a kernel line's flavours:
// 6\.8\.0\-\d+(\-generic|\-generic\-64k). Anything else is not read.
var kernelPatternRe = regexp.MustCompile(`^([0-9]{1,3})\\\.([0-9]{1,3})\\\.([0-9]{1,3})\\-\\d\+\(((?:\\-[a-z0-9]{1,30}){1,4}(?:\|(?:\\-[a-z0-9]{1,30}){1,4})*)\)$`)

// kernelFixedRe is the fixed version of a kernel line: 0:6.8.0-35.
var kernelFixedRe = regexp.MustCompile(`^0:([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}-[0-9]{1,6})$`)

// kernelVariants reads a uname pattern: the line ("6.8.0") and its
// flavours ("generic", "generic-64k").
func kernelVariants(pattern string) (string, []string, bool) {
	m := kernelPatternRe.FindStringSubmatch(strings.TrimSpace(pattern))
	if m == nil {
		return "", nil, false
	}
	alts := strings.Split(m[4], "|")
	if len(alts) > 16 {
		return "", nil, false
	}
	var flavours []string
	for _, alt := range alts {
		flavours = append(flavours, strings.TrimPrefix(strings.ReplaceAll(alt, `\-`, "-"), "-"))
	}
	return m[1] + "." + m[2] + "." + m[3], flavours, true
}

// runningKernelPrefix starts the package a running kernel is matched as.
const runningKernelPrefix = "linux-running-"

// kernelPackage is the package of a kernel line and flavour.
func kernelPackage(line, flavour string) string { return runningKernelPrefix + line + "-" + flavour }

// unameRe is Ubuntu's uname -r: line, ABI and flavour (6.8.0-35-generic).
var unameRe = regexp.MustCompile(`^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})-([0-9]{1,6})-([a-z0-9]{1,30}(?:-[a-z0-9]{1,30}){0,3})$`)

// RunningKernel is the package and version an Ubuntu server's running
// kernel (uname -r) is matched as: 6.8.0-35-generic is
// linux-running-6.8.0-generic at 6.8.0-35, as Canonical's OVAL compares it.
func RunningKernel(uname string) (name, version string, ok bool) {
	m := unameRe.FindStringSubmatch(strings.TrimSpace(uname))
	if m == nil {
		return "", "", false
	}
	return kernelPackage(m[1], m[3]), m[1] + "-" + m[2], true
}

// IsRunningKernel reports whether a package name is a running kernel's.
func IsRunningKernel(name string) bool { return strings.HasPrefix(name, runningKernelPrefix) }

func (c *ovalCriteria) tests(out []string) []string {
	for _, t := range c.Criterion {
		out = append(out, t.TestRef)
	}
	for i := range c.Criteria {
		out = c.Criteria[i].tests(out)
	}
	return out
}

type ovalRef struct {
	Ref string `xml:"object_ref,attr"`
}

type ovalStateRef struct {
	Ref string `xml:"state_ref,attr"`
}

type dpkgTest struct {
	ID     string       `xml:"id,attr"`
	Object ovalRef      `xml:"object"`
	State  ovalStateRef `xml:"state"`
}

type dpkgObject struct {
	ID   string `xml:"id,attr"`
	Name struct {
		VarRef string `xml:"var_ref,attr"`
		Value  string `xml:",chardata"`
	} `xml:"name"`
}

type dpkgState struct {
	ID  string `xml:"id,attr"`
	EVR struct {
		Datatype  string `xml:"datatype,attr"`
		Operation string `xml:"operation,attr"`
		Value     string `xml:",chardata"`
	} `xml:"evr"`
}

type constantVariable struct {
	ID     string   `xml:"id,attr"`
	Values []string `xml:"value"`
}

var (
	usnRe     = regexp.MustCompile(`^USN-[0-9]{1,6}-[0-9]{1,3}$`)
	debNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	debVerRe  = regexp.MustCompile(`^([0-9]{1,9}:)?[0-9][A-Za-z0-9.+~-]{0,127}$`)
)

var ubuntuSeverity = map[string]string{"negligible": "LOW", "low": "LOW", "medium": "MODERATE", "high": "HIGH", "critical": "CRITICAL"}

// severity is Canonical's priority, which knows how Ubuntu builds the
// package, except that a high one with a critical CVSS score is critical:
// Canonical keeps "critical" for very few. A lower priority is not raised.
func (d *ovalDefinition) severity() string {
	s := ubuntuSeverity[strings.ToLower(d.Metadata.Advisory.Severity)]
	if s != "HIGH" {
		return s
	}
	for _, c := range d.Metadata.Advisory.CVE {
		if v, err := strconv.ParseFloat(c.Score, 64); err == nil && v >= 9 && v <= 10 {
			return "CRITICAL"
		}
	}
	return s
}

// ovalDoc is what an OVAL file holds besides its definitions.
type ovalDoc struct {
	tests   map[string]dpkgTest
	objects map[string]dpkgObject
	states  map[string]dpkgState
	vars    map[string][]string
	kernel  *kernelTests
}

// readOVAL reads a release's file and gives each definition to def, which
// must keep only what it needs of it. A file for another release is
// rejected.
func readOVAL(codename string, r io.Reader, def func(*ovalDefinition)) (*ovalDoc, error) {
	prefix := "oval:com.ubuntu." + codename + ":"
	lr := &io.LimitedReader{R: r, N: maxOVAL + 1}
	dec := xml.NewDecoder(lr)
	kt := &kernelTests{unameTests: map[string]string{}, unameStates: map[string]string{},
		varTests: map[string]string{}, varStates: map[string]dpkgState{}}
	doc := &ovalDoc{tests: map[string]dpkgTest{}, objects: map[string]dpkgObject{}, states: map[string]dpkgState{},
		vars: map[string][]string{}, kernel: kt}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if lr.N <= 0 {
				return nil, fmt.Errorf("%w: over %d bytes decompressed", ErrRejected, maxOVAL)
			}
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var into any
		isVarTest := false
		switch se.Name.Local {
		case "definition":
			into = &ovalDefinition{}
		case "dpkginfo_test":
			into = &dpkgTest{}
		case "dpkginfo_object":
			into = &dpkgObject{}
		case "dpkginfo_state":
			into = &dpkgState{}
		case "constant_variable":
			into = &constantVariable{}
		case "uname_test":
			into = &unameTest{}
		case "uname_state":
			into = &unameState{}
		case "variable_test":
			into = &unameTest{} // same shape: id and state_ref
			isVarTest = true
		case "variable_state":
			into = &variableState{}
		default:
			continue
		}
		if err := dec.DecodeElement(into, &se); err != nil {
			return nil, err
		}
		switch v := into.(type) {
		case *ovalDefinition:
			if !strings.HasPrefix(v.ID, prefix) {
				return nil, fmt.Errorf("%w: definition %.80q is not for %s", ErrRejected, v.ID, codename)
			}
			def(v)
		case *dpkgTest:
			doc.tests[v.ID] = *v
		case *dpkgObject:
			doc.objects[v.ID] = *v
		case *dpkgState:
			doc.states[v.ID] = *v
		case *constantVariable:
			doc.vars[v.ID] = v.Values
		case *unameTest:
			if isVarTest {
				kt.varTests[v.ID] = v.State.Ref
			} else {
				kt.unameTests[v.ID] = v.State.Ref
			}
		case *unameState:
			if v.OSRelease.Operation == "pattern match" {
				kt.unameStates[v.ID] = v.OSRelease.Value
			}
		case *variableState:
			kt.varStates[v.ID] = dpkgState{ID: v.ID, EVR: v.Value}
		}
	}
	return doc, nil
}

// parseOVAL reads one release's OVAL. A file for another release, or
// without any notice, is rejected whole; a notice that cannot be read, or
// that tests no installed package, is left out and counted.
func parseOVAL(eco, codename string, r io.Reader) (map[string]*Record, int, error) {
	var defs []ovalDefinition
	doc, err := readOVAL(codename, r, func(d *ovalDefinition) { defs = append(defs, *d) })
	if err != nil {
		return nil, 0, err
	}
	recs, skipped := map[string]*Record{}, 0
	for i := range defs {
		d := &defs[i]
		if d.Class != "patch" {
			continue
		}
		rec, ok := ovalRecord(eco, d, doc.tests, doc.objects, doc.states, doc.vars, doc.kernel)
		if !ok {
			skipped++
			continue
		}
		if old := recs[rec.ID]; old != nil {
			rec.Affected = mergeAffected(old.Affected, rec.Affected)
		}
		recs[rec.ID] = rec
	}
	if len(recs) == 0 {
		return nil, 0, fmt.Errorf("%w: no notices", ErrRejected)
	}
	return recs, skipped, nil
}

func ovalRecord(eco string, d *ovalDefinition, tests map[string]dpkgTest, objects map[string]dpkgObject,
	states map[string]dpkgState, vars map[string][]string, kt *kernelTests) (*Record, bool) {
	r := &Record{}
	for _, ref := range d.Metadata.References {
		switch {
		case ref.Source == "USN" && r.ID == "":
			r.ID = ref.RefID
		case ref.Source == "CVE" && cveRe.MatchString(ref.RefID) && !slices.Contains(r.Aliases, ref.RefID):
			r.Aliases = append(r.Aliases, ref.RefID)
		}
	}
	if !usnRe.MatchString(r.ID) {
		return nil, false
	}
	issued, err := time.Parse(time.RFC3339, d.Metadata.Advisory.Issued.Date)
	if err != nil {
		return nil, false
	}
	r.Published, r.Modified = issued.UTC(), issued.UTC() // syncFeed sets Modified
	r.DatabaseSpecific.Severity = d.severity()
	sort.Strings(r.Aliases)

	fixed := map[string]string{}
	// The running kernel: each variant with the version that fixes it.
	for _, pair := range d.Criteria.kernelPairs(kt, nil) {
		line, flavours, ok := kernelVariants(kt.unameStates[kt.unameTests[pair[0]]])
		st, found := kt.varStates[kt.varTests[pair[1]]]
		if !ok || !found || st.EVR.Operation != "less than" || st.EVR.Datatype != "debian_evr_string" {
			return nil, false
		}
		m := kernelFixedRe.FindStringSubmatch(strings.TrimSpace(st.EVR.Value))
		if m == nil {
			return nil, false
		}
		for _, f := range flavours {
			n := kernelPackage(line, f)
			if !debNameRe.MatchString(n) {
				return nil, false
			}
			fixed[n] = m[1]
		}
	}
	for _, ref := range d.Criteria.tests(nil) {
		t, ok := tests[ref]
		if !ok {
			continue // not a package test: the running kernel, the release
		}
		st, ok := states[t.State.Ref]
		if !ok || st.EVR.Operation != "less than" || st.EVR.Datatype != "debian_evr_string" {
			return nil, false
		}
		ver := strings.TrimSpace(st.EVR.Value)
		obj, ok := objects[t.Object.Ref]
		if !ok || !debVerRe.MatchString(ver) {
			return nil, false
		}
		names := []string{strings.TrimSpace(obj.Name.Value)}
		if obj.Name.VarRef != "" {
			names = vars[obj.Name.VarRef]
		}
		for _, n := range names {
			n = strings.TrimSpace(n)
			if !debNameRe.MatchString(n) {
				return nil, false
			}
			fixed[n] = ver
		}
	}
	if len(fixed) == 0 {
		return nil, false
	}
	for _, n := range sortedKeys(fixed) {
		r.Affected = append(r.Affected, Affected{
			Package: Package{Ecosystem: eco, Name: n},
			Ranges:  []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: fixed[n]}}}},
		})
	}
	if r.validate() != nil {
		return nil, false
	}
	return r, true
}

func mergeAffected(a, b []Affected) []Affected {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.ContainsFunc(out, func(y Affected) bool { return y.Package.Name == x.Package.Name }) {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Package.Name < out[j].Package.Name })
	return out
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
