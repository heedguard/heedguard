// Package identity gives every finding a stable ID.
//
// Alias sets grow: in a sample of 400, 11% of advisories gained aliases during their life
// and 7% gained another database's record ID, which joins two findings. So
// the ID is not derived from the aliases. It is minted the first time a
// finding is seen, stored with the aliases known so far (state.json) and
// found again through any alias it shares with what a scan sees:
//
//   - Per subject (ecosystem and package, or posture check and machine), the
//     advisories that share an ID or alias, even through a third one, are one
//     group.
//   - A group that shares an alias with one stored identity keeps its ID, and
//     the identity learns the new aliases. Aliases are never forgotten, so an
//     alias that disappears from a source still matches.
//   - A group that shares aliases with several identities merges them: the
//     oldest ID stays and the others are recorded as absorbed into it, so
//     decisions taken on them still apply.
//   - An identity whose aliases are now split across several groups keeps its
//     ID for the group that holds the advisory it was minted from (or, if that
//     advisory is gone, the group with the smallest ID); the other groups get
//     new IDs and inherit its decisions.
//   - A group that matches nothing gets a new ID.
//
// Minting is deterministic: the same subject and first advisory always give
// the same ID, whatever the order of the input.
package identity

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
)

// Subject is what a finding is about: a package, or a posture check on a
// machine.
type Subject struct {
	Ecosystem, Package string
	Check, Machine     string
}

func subjectOf(id contract.Identity) Subject {
	return Subject{id.Ecosystem, id.Package, id.Check, id.Machine}
}

// Advisory is one record a scan matched for a subject: its own ID and its
// aliases. For a posture check, ID is the check and there are no aliases.
type Advisory struct {
	ID      string
	Aliases []string
}

// Observation is everything one scan saw for one subject.
type Observation struct {
	Subject    Subject
	Advisories []Advisory
}

// Assigned is the ID of one finding of this scan.
type Assigned struct {
	ID         string
	Subject    Subject
	Advisories []string // the group's own advisory IDs, sorted
	Aliases    []string // every ID and alias of the group, sorted
}

// Event says how an identity changed; the engine logs it and carries
// decisions over.
type Event struct {
	Kind string   // minted, merged, split
	ID   string   // the minted ID, the ID that stays, or the ID that was split
	From []string // merged: IDs absorbed; split: new IDs that inherit its decisions
}

// Result of one assignment.
type Result struct {
	Findings   []Assigned
	Identities []contract.Identity // the new registry, to store in state.json
	Events     []Event
}

// Assign gives an ID to every group in obs, updating the stored identities.
// It does not modify stored.
func Assign(stored []contract.Identity, obs []Observation, now time.Time) Result {
	now = now.UTC()
	reg := make([]contract.Identity, 0, len(stored))
	used := map[string]bool{}
	for _, id := range stored {
		c := id
		c.Aliases = append([]string(nil), id.Aliases...)
		c.Absorbed = append([]string(nil), id.Absorbed...)
		reg = append(reg, c)
		used[c.ID] = true
		for _, a := range c.Absorbed {
			used[a] = true
		}
	}

	bySubject := map[Subject][]int{}
	for i, id := range reg {
		s := subjectOf(id)
		bySubject[s] = append(bySubject[s], i)
	}
	merged := map[Subject][]Advisory{}
	var subjects []Subject
	for _, o := range obs {
		if _, ok := merged[o.Subject]; !ok {
			subjects = append(subjects, o.Subject)
		}
		merged[o.Subject] = append(merged[o.Subject], o.Advisories...)
	}
	sort.Slice(subjects, func(i, j int) bool { return lessSubject(subjects[i], subjects[j]) })

	var res Result
	dropped := map[int]bool{}
	for _, s := range subjects {
		groups := group(merged[s])
		assignSubject(s, groups, bySubject[s], reg, dropped, used, now, &res)
	}
	for i, id := range reg {
		if !dropped[i] {
			res.Identities = append(res.Identities, id)
		}
	}
	sort.Slice(res.Identities, func(i, j int) bool { return res.Identities[i].ID < res.Identities[j].ID })
	sort.Slice(res.Findings, func(i, j int) bool { return res.Findings[i].ID < res.Findings[j].ID })
	return res
}

// Canonical follows absorbed IDs to the identity that holds them now. It
// returns "" when the ID is unknown.
func Canonical(identities []contract.Identity, id string) string {
	for _, x := range identities {
		if x.ID == id {
			return x.ID
		}
		for _, a := range x.Absorbed {
			if a == id {
				return x.ID
			}
		}
	}
	return ""
}

type grp struct {
	advisories []string        // own IDs, sorted
	aliases    map[string]bool // own IDs and aliases
}

// group joins advisories that share an ID or alias, transitively.
func group(advs []Advisory) []grp {
	parent := map[string]string{}
	var find func(string) string
	find = func(x string) string {
		if _, ok := parent[x]; !ok {
			parent[x] = x
		}
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b string) {
		ra, rb := find(a), find(b)
		if ra != rb {
			if rb < ra {
				ra, rb = rb, ra
			}
			parent[rb] = ra
		}
	}
	for _, a := range advs {
		find(a.ID)
		for _, x := range a.Aliases {
			union(a.ID, x)
		}
	}
	byRoot := map[string]*grp{}
	for _, a := range advs {
		r := find(a.ID)
		g := byRoot[r]
		if g == nil {
			g = &grp{aliases: map[string]bool{}}
			byRoot[r] = g
		}
		g.advisories = append(g.advisories, a.ID)
		g.aliases[a.ID] = true
		for _, x := range a.Aliases {
			g.aliases[x] = true
		}
	}
	out := make([]grp, 0, len(byRoot))
	for _, g := range byRoot {
		sort.Strings(g.advisories)
		g.advisories = dedupe(g.advisories)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].advisories[0] < out[j].advisories[0] })
	return out
}

func assignSubject(s Subject, groups []grp, stored []int, reg []contract.Identity,
	dropped map[int]bool, used map[string]bool, now time.Time, res *Result) {

	// Bipartite graph between this scan's groups and the stored identities
	// that share an alias with them; each connected component is resolved
	// on its own.
	gEdges := make([][]int, len(groups))
	iEdges := map[int][]int{}
	for gi, g := range groups {
		for _, ri := range stored {
			if dropped[ri] {
				continue
			}
			for _, a := range reg[ri].Aliases {
				if g.aliases[a] {
					gEdges[gi] = append(gEdges[gi], ri)
					iEdges[ri] = append(iEdges[ri], gi)
					break
				}
			}
		}
	}
	seen := make([]bool, len(groups))
	for start := range groups {
		if seen[start] {
			continue
		}
		var cg []int
		ci := map[int]bool{}
		queue := []int{start}
		seen[start] = true
		for len(queue) > 0 {
			gi := queue[0]
			queue = queue[1:]
			cg = append(cg, gi)
			for _, ri := range gEdges[gi] {
				if ci[ri] {
					continue
				}
				ci[ri] = true
				for _, gj := range iEdges[ri] {
					if !seen[gj] {
						seen[gj] = true
						queue = append(queue, gj)
					}
				}
			}
		}
		sort.Ints(cg)
		ids := make([]int, 0, len(ci))
		for ri := range ci {
			ids = append(ids, ri)
		}
		resolve(s, groups, cg, ids, reg, dropped, used, now, res)
	}
}

func resolve(s Subject, groups []grp, cg, ids []int, reg []contract.Identity,
	dropped map[int]bool, used map[string]bool, now time.Time, res *Result) {

	if len(ids) == 0 {
		for _, gi := range cg {
			g := groups[gi]
			id := mint(s, g.advisories[0], used)
			res.Identities = append(res.Identities, newIdentity(s, id, g, now))
			res.Events = append(res.Events, Event{Kind: "minted", ID: id})
			res.Findings = append(res.Findings, assigned(id, s, g))
		}
		return
	}

	// Merge every stored identity of the component into the oldest one.
	sort.Slice(ids, func(i, j int) bool {
		a, b := reg[ids[i]], reg[ids[j]]
		if !a.MintedAt.Equal(b.MintedAt) {
			return a.MintedAt.Before(b.MintedAt)
		}
		return a.ID < b.ID
	})
	keep := ids[0]
	if len(ids) > 1 {
		var absorbed []string
		for _, ri := range ids[1:] {
			absorbed = append(absorbed, reg[ri].ID)
			reg[keep].Absorbed = append(reg[keep].Absorbed, reg[ri].ID)
			reg[keep].Absorbed = append(reg[keep].Absorbed, reg[ri].Absorbed...)
			reg[keep].Aliases = append(reg[keep].Aliases, reg[ri].Aliases...)
			dropped[ri] = true
		}
		reg[keep].Absorbed = dedupe(sorted(reg[keep].Absorbed))
		sort.Strings(absorbed)
		res.Events = append(res.Events, Event{Kind: "merged", ID: reg[keep].ID, From: absorbed})
	}

	// One group: it keeps the ID and the identity learns its aliases.
	if len(cg) == 1 {
		g := groups[cg[0]]
		reg[keep].Aliases = dedupe(sorted(append(reg[keep].Aliases, keys(g.aliases)...)))
		res.Findings = append(res.Findings, assigned(reg[keep].ID, s, g))
		return
	}

	// Several groups: a split. The group holding the advisory the identity
	// was minted from keeps the ID; if none does, the first group by ID.
	owner := cg[0]
	for _, gi := range cg {
		if groups[gi].aliases[reg[keep].MintedFrom] {
			owner = gi
			break
		}
	}
	var heirs []string
	for _, gi := range cg {
		g := groups[gi]
		if gi == owner {
			// Only its own aliases now, or the next scan would match the
			// other parts again and split once more.
			reg[keep].Aliases = keys(g.aliases)
			res.Findings = append(res.Findings, assigned(reg[keep].ID, s, g))
			continue
		}
		id := mint(s, g.advisories[0], used)
		res.Identities = append(res.Identities, newIdentity(s, id, g, now))
		res.Findings = append(res.Findings, assigned(id, s, g))
		heirs = append(heirs, id)
	}
	sort.Strings(heirs)
	res.Events = append(res.Events, Event{Kind: "split", ID: reg[keep].ID, From: heirs})
}

func newIdentity(s Subject, id string, g grp, now time.Time) contract.Identity {
	return contract.Identity{
		ID: id, Ecosystem: s.Ecosystem, Package: s.Package, Check: s.Check, Machine: s.Machine,
		Aliases: keys(g.aliases), MintedAt: now, MintedFrom: g.advisories[0],
	}
}

func assigned(id string, s Subject, g grp) Assigned {
	return Assigned{ID: id, Subject: s, Advisories: g.advisories, Aliases: keys(g.aliases)}
}

// crockford is Crockford's base32 alphabet: no I, L, O or U.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// mint derives "F-" and 10 base32 characters from the subject and the
// advisory the identity is created from. On the rare collision with an ID
// already in use it hashes again with a counter.
func mint(s Subject, from string, used map[string]bool) string {
	for n := uint64(0); ; n++ {
		h := sha256.New()
		for _, part := range []string{s.Ecosystem, s.Package, s.Check, s.Machine, from} {
			h.Write([]byte(part))
			h.Write([]byte{0})
		}
		if n > 0 {
			var b [8]byte
			binary.BigEndian.PutUint64(b[:], n)
			h.Write(b[:])
		}
		v := binary.BigEndian.Uint64(h.Sum(nil)[:8]) >> 14 // top 50 bits
		buf := []byte("F-0000000000")
		for i := 11; i >= 2; i-- {
			buf[i] = crockford[v&31]
			v >>= 5
		}
		id := string(buf)
		if !used[id] {
			used[id] = true
			return id
		}
	}
}

func lessSubject(a, b Subject) bool {
	if a.Ecosystem != b.Ecosystem {
		return a.Ecosystem < b.Ecosystem
	}
	if a.Package != b.Package {
		return a.Package < b.Package
	}
	if a.Check != b.Check {
		return a.Check < b.Check
	}
	return a.Machine < b.Machine
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sorted(s []string) []string { sort.Strings(s); return s }

func dedupe(s []string) []string {
	out := s[:0]
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}
