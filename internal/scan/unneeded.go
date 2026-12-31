package scan

import (
	"path/filepath"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/walk"
)

// idleAfter is how long a repo goes without activity before a finding in it
// says so.
const idleAfter = 180 * 24 * time.Hour

// idleRepos are the repos without activity for that long, with the last
// day of it. A repo and its worktrees are as recent as the most recent of
// them, and one whose activity is not known is not idle.
func idleRepos(repos []walk.Repo, now time.Time) map[string]time.Time {
	group := func(r walk.Repo) string {
		if r.Worktree && r.MainRepo != "" {
			return r.MainRepo
		}
		return r.Root
	}
	last, unknown := map[string]time.Time{}, map[string]bool{}
	for _, r := range repos {
		g := group(r)
		if r.LastActivity.IsZero() {
			unknown[g] = true
		}
		if r.LastActivity.After(last[g]) {
			last[g] = r.LastActivity
		}
	}
	out := map[string]time.Time{}
	for _, r := range repos {
		if g := group(r); !unknown[g] && now.Sub(last[g]) > idleAfter {
			out[r.Root] = last[g]
		}
	}
	return out
}

// unneeded is what says that a package could go instead of being updated,
// nil when nothing does. own is the location's command.
func unneeded(p *Package, idle map[string]time.Time, own *contract.Command) *contract.Unneeded {
	switch {
	case p.Machine != "":
		return nil // a server is not judged from here
	case p.Unneeded != "" && p.Source == "homebrew-formula":
		return fix.RemoveFormula(p.Name, p.Tap, own)
	case p.Unneeded != "":
		return fix.RemoveVoltaNode(p.Unneeded, p.Newer, own)
	}
	if at, ok := idle[p.Repo]; ok && p.Repo != "" {
		return fix.IdleRepo(at.Local().Format("2006-01-02"))
	}
	return nil
}

// unreadFolder reports whether a scan left a folder or a package.json
// unread: a project in it may ask for a runtime.
func unreadFolder(unread []string) bool {
	for _, p := range unread {
		base := filepath.Base(p)
		if _, _, lock := walk.IsCandidate(base); !lock || base == "package.json" {
			return true
		}
	}
	return false
}
