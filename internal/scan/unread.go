package scan

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/agents"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/walk"
)

// missingRoots notes the watched folders that are not there, such as those
// on a disk that is not connected. It runs after the lockfiles are
// read, so that a disk taken out in the middle of a scan counts too.
func (in *Input) missingRoots(roots []walk.Root) {
	for _, r := range roots {
		p, missing := walk.Missing(r.Path)
		if !missing {
			continue
		}
		in.Unread = append(in.Unread, filepath.Clean(r.Path), p)
		in.NotVerif = append(in.NotVerif, contract.NotVerifiable{Machine: Local, Check: "folder", Reason: "missing", Detail: r.Path})
	}
	slices.Sort(in.Unread)
	in.Unread = slices.Compact(in.Unread)
}

// unread reports whether a path of this Mac was out of this scan's reach:
// not seeing something there proves nothing. What the user excluded is not
// unread: it is not looked for.
func (in *Input) unread(path string) bool {
	return !in.reread[path] && walk.Within(path, in.Unread) && !walk.Within(path, in.Excluded)
}

// CarryUnread takes from the last saved input what it had in the folders
// this scan could not read: their packages, repos and agent configuration
// stay as they were last read, so that their findings neither pass for
// resolved nor lose a location, and new advisories still reach them.
func (in *Input) CarryUnread(cache string) error {
	if len(in.Unread) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for i := range in.Packages {
		if p := &in.Packages[i]; p.Machine == "" && in.unread(p.Path) {
			seen[p.Path] = true
		}
	}
	var prev Input
	want := func(_, _, path, _ string) bool { return in.unread(path) && !seen[path] }
	var carried []Package
	err := read(cache, func(h Input) bool { prev = h; return true }, want, func(p Package) {
		if p.Machine == "" {
			carried = append(carried, p)
		}
	})
	if err != nil {
		return err
	}
	for _, p := range carried {
		in.Counts[p.Ecosystem]++
	}
	in.Carried = len(carried)
	in.Packages = append(in.Packages, carried...)
	sortPackages(in.Packages)
	in.intern()

	for _, r := range prev.Repos {
		if in.unread(r.Root) && !slices.ContainsFunc(in.Repos, func(x walk.Repo) bool { return x.Root == r.Root }) {
			in.Repos = append(in.Repos, r)
		}
	}
	slices.SortFunc(in.Repos, func(a, b walk.Repo) int { return strings.Compare(a.Root, b.Root) })
	for _, f := range prev.Posture {
		if in.unread(f.Path) && !slices.ContainsFunc(in.Posture, func(x agents.Failure) bool { return x.Path == f.Path && x.Rule == f.Rule }) {
			in.Posture = append(in.Posture, f)
		}
	}
	return nil
}
