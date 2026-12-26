package level

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

var errVector = errors.New("invalid CVSS vector")

// parseVector splits "CVSS:x.y/K:V/…" into its version and metrics. Every
// metric must be known, appear once and have a valid value; the base
// metrics must all be there. Advisory data is not trusted.
func parseVector(vec string, known map[string]string, base []string) (string, map[string]string, error) {
	parts := strings.Split(strings.TrimSuffix(vec, "/"), "/")
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "CVSS:") {
		return "", nil, errVector
	}
	m := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		vals, known := known[k]
		if !ok || !known || v == "" || strings.Contains(v, ",") || !strings.Contains(","+vals+",", ","+v+",") {
			return "", nil, fmt.Errorf("%w: %q", errVector, p)
		}
		if _, dup := m[k]; dup {
			return "", nil, fmt.Errorf("%w: %s twice", errVector, k)
		}
		m[k] = v
	}
	for _, k := range base {
		if _, ok := m[k]; !ok {
			return "", nil, fmt.Errorf("%w: no %s", errVector, k)
		}
	}
	return strings.TrimPrefix(parts[0], "CVSS:"), m, nil
}

// Score returns the base score of a CVSS v3.0, v3.1 or v4.0 vector.
func Score(vec string) (float64, error) {
	switch {
	case strings.HasPrefix(vec, "CVSS:3.0/"), strings.HasPrefix(vec, "CVSS:3.1/"):
		return score3(vec)
	case strings.HasPrefix(vec, "CVSS:4.0/"):
		return score4(vec)
	}
	return 0, fmt.Errorf("%w: unsupported version", errVector)
}

// ---------- CVSS v3 ----------

var v3Metrics = map[string]string{
	"AV": "N,A,L,P", "AC": "L,H", "PR": "N,L,H", "UI": "N,R", "S": "U,C", "C": "H,L,N", "I": "H,L,N", "A": "H,L,N",
	// Temporal and environmental metrics are accepted and do not change
	// the base score.
	"E": "X,U,P,F,H", "RL": "X,O,T,W,U", "RC": "X,U,R,C",
	"CR": "X,L,M,H", "IR": "X,L,M,H", "AR": "X,L,M,H",
	"MAV": "X,N,A,L,P", "MAC": "X,L,H", "MPR": "X,N,L,H", "MUI": "X,N,R", "MS": "X,U,C",
	"MC": "X,N,L,H", "MI": "X,N,L,H", "MA": "X,N,L,H",
}

var v3Base = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// score3 is the base score of CVSS v3.1, section 7.1 of its specification.
// v3.0 vectors use the same formula; 3.1 only made the rounding exact.
func score3(vec string) (float64, error) {
	_, m, err := parseVector(vec, v3Metrics, v3Base)
	if err != nil {
		return 0, err
	}
	changed := m["S"] == "C"
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
	ac := map[string]float64{"L": 0.77, "H": 0.44}[m["AC"]]
	pr := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
	if changed {
		pr = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}[m["PR"]]
	}
	ui := map[string]float64{"N": 0.85, "R": 0.62}[m["UI"]]
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	iss := 1 - (1-cia[m["C"]])*(1-cia[m["I"]])*(1-cia[m["A"]])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, nil
	}
	expl := 8.22 * av * ac * pr * ui
	if changed {
		return roundup(math.Min(1.08*(impact+expl), 10)), nil
	}
	return roundup(math.Min(impact+expl, 10)), nil
}

// roundup is Appendix A of CVSS v3.1: the smallest number with one decimal
// that is not below x, without floating-point surprises.
func roundup(x float64) float64 {
	i := int64(math.Round(x * 100000))
	if i%10000 == 0 {
		return float64(i) / 100000
	}
	return float64(i/10000+1) / 10
}

// ---------- CVSS v4 ----------

// What follows ports FIRST's reference calculator (cvss_score.js, with
// max_composed.js and max_severity.js), keeping its order of operations so
// the floating-point results match. Copyright FIRST, Red Hat, and
// contributors; BSD-2-Clause, see LICENSE-cvss4.

var v4Metrics = map[string]string{
	"AV": "N,A,L,P", "AC": "L,H", "AT": "N,P", "PR": "N,L,H", "UI": "N,P,A",
	"VC": "H,L,N", "VI": "H,L,N", "VA": "H,L,N", "SC": "H,L,N", "SI": "H,L,N", "SA": "H,L,N",
	"E":  "X,A,P,U",
	"CR": "X,H,M,L", "IR": "X,H,M,L", "AR": "X,H,M,L",
	"MAV": "X,N,A,L,P", "MAC": "X,L,H", "MAT": "X,N,P", "MPR": "X,N,L,H", "MUI": "X,N,P,A",
	"MVC": "X,H,L,N", "MVI": "X,H,L,N", "MVA": "X,H,L,N", "MSC": "X,H,L,N", "MSI": "X,S,H,L,N", "MSA": "X,S,H,L,N",
	"S": "X,N,P", "AU": "X,N,Y", "R": "X,A,U,I", "V": "X,D,C", "RE": "X,L,M,H", "U": "X,Clear,Green,Amber,Red",
}

var v4Base = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

var v4MaxComposed = map[int]map[byte][]string{
	1: {'0': {"AV:N/PR:N/UI:N/"}, '1': {"AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"}, '2': {"AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"}},
	2: {'0': {"AC:L/AT:N/"}, '1': {"AC:H/AT:N/", "AC:L/AT:P/"}},
	4: {'0': {"SC:H/SI:S/SA:S/"}, '1': {"SC:H/SI:H/SA:H/"}, '2': {"SC:L/SI:L/SA:L/"}},
	5: {'0': {"E:A/"}, '1': {"E:P/"}, '2': {"E:U/"}},
}

// v4MaxEQ3 is keyed by EQ3, then EQ6.
var v4MaxEQ3 = map[byte]map[byte][]string{
	'0': {'0': {"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"}, '1': {"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"}},
	'1': {'0': {"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"}, '1': {"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"}},
	'2': {'1': {"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"}},
}

var (
	v4MaxSevEQ1   = []float64{1, 4, 5}
	v4MaxSevEQ2   = []float64{1, 2}
	v4MaxSevEQ3_6 = map[[2]int]float64{{0, 0}: 7, {0, 1}: 6, {1, 0}: 8, {1, 1}: 8, {2, 1}: 10}
	v4MaxSevEQ4   = []float64{6, 5, 4}
)

var v4Levels = map[string]map[string]float64{
	"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
	"PR": {"N": 0.0, "L": 0.1, "H": 0.2},
	"UI": {"N": 0.0, "P": 0.1, "A": 0.2},
	"AC": {"L": 0.0, "H": 0.1},
	"AT": {"N": 0.0, "P": 0.1},
	"VC": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VI": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VA": {"H": 0.0, "L": 0.1, "N": 0.2},
	"SC": {"H": 0.1, "L": 0.2, "N": 0.3},
	"SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"CR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"IR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

// v4Effective is m() of the reference: the value that counts for a metric,
// with the threat and environmental defaults applied.
func v4Effective(sel map[string]string, metric string) string {
	v := sel[metric]
	if v == "" {
		v = "X"
	}
	switch {
	case metric == "E" && v == "X":
		return "A"
	case (metric == "CR" || metric == "IR" || metric == "AR") && v == "X":
		return "H"
	}
	if mv, ok := sel["M"+metric]; ok && mv != "X" {
		return mv
	}
	return v
}

func v4MacroVector(sel map[string]string) string {
	m := func(k string) string { return v4Effective(sel, k) }
	var eq [6]byte
	switch {
	case m("AV") == "N" && m("PR") == "N" && m("UI") == "N":
		eq[0] = '0'
	case (m("AV") == "N" || m("PR") == "N" || m("UI") == "N") && m("AV") != "P":
		eq[0] = '1'
	default:
		eq[0] = '2'
	}
	if m("AC") == "L" && m("AT") == "N" {
		eq[1] = '0'
	} else {
		eq[1] = '1'
	}
	switch {
	case m("VC") == "H" && m("VI") == "H":
		eq[2] = '0'
	case m("VC") == "H" || m("VI") == "H" || m("VA") == "H":
		eq[2] = '1'
	default:
		eq[2] = '2'
	}
	switch {
	case m("MSI") == "S" || m("MSA") == "S":
		eq[3] = '0'
	case m("SC") == "H" || m("SI") == "H" || m("SA") == "H":
		eq[3] = '1'
	default:
		eq[3] = '2'
	}
	switch m("E") {
	case "A":
		eq[4] = '0'
	case "P":
		eq[4] = '1'
	default:
		eq[4] = '2'
	}
	if (m("CR") == "H" && m("VC") == "H") || (m("IR") == "H" && m("VI") == "H") || (m("AR") == "H" && m("VA") == "H") {
		eq[5] = '0'
	} else {
		eq[5] = '1'
	}
	return string(eq[:])
}

func score4(vec string) (float64, error) {
	_, sel, err := parseVector(vec, v4Metrics, v4Base)
	if err != nil {
		return 0, err
	}
	m := func(k string) string { return v4Effective(sel, k) }
	if m("VC") == "N" && m("VI") == "N" && m("VA") == "N" && m("SC") == "N" && m("SI") == "N" && m("SA") == "N" {
		return 0, nil
	}
	macro := v4MacroVector(sel)
	value, ok := cvss4Lookup[macro]
	if !ok {
		return 0, fmt.Errorf("%w: no MacroVector %s", errVector, macro)
	}
	eq := func(i int) int { return int(macro[i] - '0') }
	e1, e2, e3, e4, e5, e6 := eq(0), eq(1), eq(2), eq(3), eq(4), eq(5)
	key := func(a, b, c, d, e, f int) string { return fmt.Sprintf("%d%d%d%d%d%d", a, b, c, d, e, f) }
	lower := func(k string) (float64, bool) { v, ok := cvss4Lookup[k]; return v, ok }

	s1, ok1 := lower(key(e1+1, e2, e3, e4, e5, e6))
	s2, ok2 := lower(key(e1, e2+1, e3, e4, e5, e6))
	var s36 float64
	var ok36 bool
	switch {
	case e3 == 1 && e6 == 1, e3 == 0 && e6 == 1:
		s36, ok36 = lower(key(e1, e2, e3+1, e4, e5, e6))
	case e3 == 1 && e6 == 0:
		s36, ok36 = lower(key(e1, e2, e3, e4, e5, e6+1))
	case e3 == 0 && e6 == 0:
		l, okl := lower(key(e1, e2, e3, e4, e5, e6+1))
		r, okr := lower(key(e1, e2, e3+1, e4, e5, e6))
		// The reference compares possibly-undefined numbers: a comparison
		// with a missing one is false, so it takes the right one.
		if okl && okr && l > r {
			s36, ok36 = l, true
		} else {
			s36, ok36 = r, okr
		}
	default:
		s36, ok36 = lower(key(e1, e2, e3+1, e4, e5, e6+1))
	}
	s4, ok4 := lower(key(e1, e2, e3, e4+1, e5, e6))
	s5, ok5 := lower(key(e1, e2, e3, e4, e5+1, e6))

	var maxes []string
	for _, a := range v4MaxComposed[1][macro[0]] {
		for _, b := range v4MaxComposed[2][macro[1]] {
			for _, c := range v4MaxEQ3[macro[2]][macro[5]] {
				for _, d := range v4MaxComposed[4][macro[3]] {
					for _, e := range v4MaxComposed[5][macro[4]] {
						maxes = append(maxes, a+b+c+d+e)
					}
				}
			}
		}
	}
	names := []string{"AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"}
	dist := map[string]float64{}
	for _, mx := range maxes {
		neg := false
		for _, n := range names {
			dist[n] = v4Levels[n][m(n)] - v4Levels[n][extractMetric(n, mx)]
			if dist[n] < 0 {
				neg = true
			}
		}
		if !neg {
			break // the first max vector that is not below the vector
		}
	}
	d1 := dist["AV"] + dist["PR"] + dist["UI"]
	d2 := dist["AC"] + dist["AT"]
	d36 := dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"]
	d4 := dist["SC"] + dist["SI"] + dist["SA"]

	const step = 0.1
	n := 0
	var n1, n2, n36, n4, n5 float64
	if ok1 {
		n++
		n1 = (value - s1) * (d1 / (v4MaxSevEQ1[e1] * step))
	}
	if ok2 {
		n++
		n2 = (value - s2) * (d2 / (v4MaxSevEQ2[e2] * step))
	}
	if ok36 {
		n++
		n36 = (value - s36) * (d36 / (v4MaxSevEQ3_6[[2]int{e3, e6}] * step))
	}
	if ok4 {
		n++
		n4 = (value - s4) * (d4 / (v4MaxSevEQ4[e4] * step))
	}
	if ok5 {
		n++
		n5 = (value - s5) * 0
	}
	mean := 0.0
	if n > 0 {
		mean = (n1 + n2 + n36 + n4 + n5) / float64(n)
	}
	value -= mean
	value = math.Max(0, math.Min(10, value))
	return math.Floor(value*10+0.5) / 10, nil // Math.round(value * 10) / 10
}

// extractMetric reads one metric from a max vector such as "AV:N/PR:N/".
func extractMetric(metric, s string) string {
	i := strings.Index(s, metric+":")
	if i < 0 {
		return ""
	}
	v := s[i+len(metric)+1:]
	if j := strings.IndexByte(v, '/'); j >= 0 {
		v = v[:j]
	}
	return v
}
