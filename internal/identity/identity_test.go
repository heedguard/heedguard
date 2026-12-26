package identity

import (
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
)

var (
	day1 = time.Date(2026, 5, 20, 9, 0, 0, 0, time.UTC)
	day2 = time.Date(2026, 6, 10, 9, 0, 0, 0, time.UTC)
	day3 = time.Date(2026, 7, 1, 9, 0, 0, 0, time.UTC)

	idFormat = regexp.MustCompile(`^F-[0-9A-HJKMNP-TV-Z]{10}$`)
)

func pkg(eco, name string, advs ...Advisory) Observation {
	return Observation{Subject: Subject{Ecosystem: eco, Package: name}, Advisories: advs}
}

func adv(id string, aliases ...string) Advisory { return Advisory{ID: id, Aliases: aliases} }

// run assigns one scan after another and returns the result of each.
func run(scans ...[]Observation) []Result {
	var reg []contract.Identity
	var out []Result
	for i, obs := range scans {
		r := Assign(reg, obs, day1.AddDate(0, 0, 10*i))
		reg = r.Identities
		out = append(out, r)
	}
	return out
}

func ids(r Result) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID)
	}
	return out
}

func kinds(r Result) []string {
	var out []string
	for _, e := range r.Events {
		out = append(out, e.Kind)
	}
	return out
}

// Real advisories whose aliases grew.
func TestRealCasesFrom13(t *testing.T) {
	t.Run("GHSA gains its CVE: same ID", func(t *testing.T) {
		r := run(
			[]Observation{pkg("npm", "vite", adv("GHSA-p9ff-h696-f583"))},
			[]Observation{pkg("npm", "vite", adv("GHSA-p9ff-h696-f583", "CVE-2026-39363"))},
		)
		if !reflect.DeepEqual(ids(r[0]), ids(r[1])) {
			t.Fatalf("ID changed: %v → %v", ids(r[0]), ids(r[1]))
		}
		if got := kinds(r[1]); len(got) != 0 {
			t.Fatalf("events %v", got)
		}
		if got := r[1].Identities[0].Aliases; !reflect.DeepEqual(got, []string{"CVE-2026-39363", "GHSA-p9ff-h696-f583"}) {
			t.Fatalf("aliases %v", got)
		}
	})

	t.Run("PYSEC gains the GHSA that existed apart: merge, oldest stays", func(t *testing.T) {
		pysec := adv("PYSEC-2025-190", "CVE-2025-2149")
		r := run(
			[]Observation{pkg("PyPI", "torch", pysec)},
			[]Observation{pkg("PyPI", "torch", pysec, adv("GHSA-x3gm-94wq-g975"))},
			[]Observation{pkg("PyPI", "torch", adv("PYSEC-2025-190", "CVE-2025-2149", "GHSA-x3gm-94wq-g975"),
				adv("GHSA-x3gm-94wq-g975", "CVE-2025-2149"))},
		)
		old := ids(r[0])[0]
		if n := len(r[1].Findings); n != 2 {
			t.Fatalf("second scan: %d findings, want 2 (they are not linked yet)", n)
		}
		ghsa := ""
		for _, id := range ids(r[1]) {
			if id != old {
				ghsa = id
			}
		}
		if got := ids(r[2]); !reflect.DeepEqual(got, []string{old}) {
			t.Fatalf("after the link: %v, want only %s", got, old)
		}
		want := []Event{{Kind: "merged", ID: old, From: []string{ghsa}}}
		if !reflect.DeepEqual(r[2].Events, want) {
			t.Fatalf("events %+v, want %+v", r[2].Events, want)
		}
		if got := Canonical(r[2].Identities, ghsa); got != old {
			t.Fatalf("Canonical(%s) = %q, want %s", ghsa, got, old)
		}
	})

	t.Run("duplicate GHSA records that cite each other: one finding", func(t *testing.T) {
		r := run([]Observation{pkg("npm", "path-to-regexp",
			adv("GHSA-37ch-88jc-xwx2", "CVE-2024-45296", "CVE-2026-4867", "GHSA-9wv6-86v2-598j"),
			adv("GHSA-9wv6-86v2-598j", "CVE-2024-45296", "CVE-2026-4867", "GHSA-37ch-88jc-xwx2"))})
		if n := len(r[0].Findings); n != 1 {
			t.Fatalf("%d findings", n)
		}
		f := r[0].Findings[0]
		if !reflect.DeepEqual(f.Advisories, []string{"GHSA-37ch-88jc-xwx2", "GHSA-9wv6-86v2-598j"}) {
			t.Fatalf("advisories %v", f.Advisories)
		}
	})

	t.Run("golang.org/x/net: two GHSA and a GO are one finding", func(t *testing.T) {
		r := run([]Observation{pkg("Go", "golang.org/x/net",
			adv("GHSA-39qc-96h7-956f", "CVE-2019-9512", "CVE-2019-9514", "GHSA-hgr8-6h9x-f7q9", "GO-2022-0536"),
			adv("GHSA-hgr8-6h9x-f7q9", "CVE-2019-9512", "CVE-2019-9514", "GHSA-39qc-96h7-956f", "GO-2022-0536"),
			adv("GO-2022-0536", "CVE-2019-9512", "CVE-2019-9514", "GHSA-39qc-96h7-956f", "GHSA-hgr8-6h9x-f7q9"))})
		if n := len(r[0].Findings); n != 1 {
			t.Fatalf("%d findings", n)
		}
	})
}

func TestRules(t *testing.T) {
	t.Run("joined through a chain", func(t *testing.T) {
		r := run([]Observation{pkg("Go", "m", adv("GHSA-aaaa", "CVE-1"), adv("GO-1", "CVE-1", "GHSA-bbbb"), adv("GHSA-bbbb"))})
		if n := len(r[0].Findings); n != 1 {
			t.Fatalf("%d findings", n)
		}
	})

	t.Run("same advisory in two packages: two IDs", func(t *testing.T) {
		r := run([]Observation{pkg("npm", "a", adv("GHSA-x")), pkg("npm", "b", adv("GHSA-x"))})
		if got := ids(r[0]); len(got) != 2 || got[0] == got[1] {
			t.Fatalf("%v", got)
		}
	})

	t.Run("an alias disappears: same ID", func(t *testing.T) {
		r := run(
			[]Observation{pkg("npm", "a", adv("GHSA-x", "CVE-1"))},
			[]Observation{pkg("npm", "a", adv("CVE-1"))},
		)
		if !reflect.DeepEqual(ids(r[0]), ids(r[1])) {
			t.Fatalf("%v → %v", ids(r[0]), ids(r[1]))
		}
	})

	t.Run("finding gone, then back: same ID", func(t *testing.T) {
		r := run(
			[]Observation{pkg("npm", "a", adv("GHSA-x"))},
			nil,
			[]Observation{pkg("npm", "a", adv("GHSA-x"))},
		)
		if len(r[1].Identities) != 1 || !reflect.DeepEqual(ids(r[0]), ids(r[2])) {
			t.Fatalf("%v → %v", ids(r[0]), ids(r[2]))
		}
	})

	t.Run("split: the part with the original advisory keeps the ID", func(t *testing.T) {
		r := run(
			[]Observation{pkg("npm", "a", adv("GHSA-x", "GHSA-y"), adv("GHSA-y", "GHSA-x"))},
			[]Observation{pkg("npm", "a", adv("GHSA-x"), adv("GHSA-y"))},
			[]Observation{pkg("npm", "a", adv("GHSA-x"), adv("GHSA-y"))},
		)
		old := ids(r[0])[0]
		if r[0].Identities[0].MintedFrom != "GHSA-x" {
			t.Fatalf("minted from %s", r[0].Identities[0].MintedFrom)
		}
		var heir string
		for _, f := range r[1].Findings {
			switch f.Advisories[0] {
			case "GHSA-x":
				if f.ID != old {
					t.Fatalf("GHSA-x got %s, want %s", f.ID, old)
				}
			case "GHSA-y":
				heir = f.ID
			}
		}
		want := []Event{{Kind: "split", ID: old, From: []string{heir}}}
		if !reflect.DeepEqual(r[1].Events, want) {
			t.Fatalf("events %+v, want %+v", r[1].Events, want)
		}
		if !reflect.DeepEqual(ids(r[1]), ids(r[2])) || len(r[2].Events) != 0 {
			t.Fatalf("not stable after the split: %v → %v, events %+v", ids(r[1]), ids(r[2]), r[2].Events)
		}
	})

	t.Run("posture check", func(t *testing.T) {
		obs := []Observation{{Subject: Subject{Check: "H-07", Machine: "web-01"}, Advisories: []Advisory{adv("H-07")}}}
		r := run(obs, obs)
		if !reflect.DeepEqual(ids(r[0]), ids(r[1])) || r[0].Identities[0].Check != "H-07" {
			t.Fatalf("%v → %v", ids(r[0]), ids(r[1]))
		}
	})
}

func TestMintingIsDeterministic(t *testing.T) {
	a := Assign(nil, []Observation{pkg("npm", "a", adv("GHSA-y"), adv("GHSA-x", "GHSA-y")), pkg("npm", "b", adv("GHSA-z"))}, day1)
	b := Assign(nil, []Observation{pkg("npm", "b", adv("GHSA-z")), pkg("npm", "a", adv("GHSA-x", "GHSA-y"), adv("GHSA-y"))}, day3)
	if !reflect.DeepEqual(ids(a), ids(b)) {
		t.Fatalf("order or time changed the IDs: %v vs %v", ids(a), ids(b))
	}
	for _, id := range ids(a) {
		if !idFormat.MatchString(id) {
			t.Errorf("ID %q", id)
		}
	}
}

func TestMintAvoidsCollisions(t *testing.T) {
	s := Subject{Ecosystem: "npm", Package: "a"}
	first := mint(s, "GHSA-x", map[string]bool{})
	second := mint(s, "GHSA-x", map[string]bool{first: true})
	if first == second || !idFormat.MatchString(second) {
		t.Fatalf("%s, %s", first, second)
	}
}

func TestAbsorbedIDsAreKnownAndUnused(t *testing.T) {
	stored := []contract.Identity{
		{ID: "F-AAAAAAAAAA", Ecosystem: "npm", Package: "a", Aliases: []string{"GHSA-x"}, MintedAt: day1, MintedFrom: "GHSA-x", Absorbed: []string{"F-BBBBBBBBBB"}},
		{ID: "F-CCCCCCCCCC", Ecosystem: "npm", Package: "a", Aliases: []string{"GHSA-y"}, MintedAt: day2, MintedFrom: "GHSA-y"},
	}
	r := Assign(stored, []Observation{pkg("npm", "a", adv("GHSA-x", "GHSA-y"))}, day3)
	if len(r.Identities) != 1 {
		t.Fatalf("%d identities", len(r.Identities))
	}
	got := r.Identities[0]
	if got.ID != "F-AAAAAAAAAA" || !reflect.DeepEqual(got.Absorbed, []string{"F-BBBBBBBBBB", "F-CCCCCCCCCC"}) {
		t.Fatalf("%+v", got)
	}
	for _, old := range []string{"F-BBBBBBBBBB", "F-CCCCCCCCCC"} {
		if Canonical(r.Identities, old) != "F-AAAAAAAAAA" {
			t.Errorf("Canonical(%s)", old)
		}
	}
	if stored[0].Absorbed[0] != "F-BBBBBBBBBB" || len(stored[0].Absorbed) != 1 {
		t.Fatal("Assign modified its input")
	}
}
