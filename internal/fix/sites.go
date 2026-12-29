package fix

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/walk"
)

// Item is one location of one finding, with its plan.
type Item struct {
	Finding string // finding ID
	Loc     Location
	Plan    Plan
	// TestData: a test input for its finding. The site's command leaves
	// it out: updating it would break the project's tests.
	TestData bool
	// Repo is the root of the innermost repo holding the lockfile, from
	// the walk; "" outside a repo.
	Repo string
	// ModTime of the lockfile, for folders that are not repos.
	ModTime time.Time
}

// Sites groups items into sites («Presentación por sitio»): a
// repo with its linked worktrees, a folder with lockfiles outside any repo,
// a global tool, a Homebrew formula or a Python environment. It returns
// the sites sorted by kind and path, and the site ID of each item.
//
// A site gets a command when the commands of its locations can be merged:
// the same template in the same folder becomes one command with every
// package (the highest fixed version when two findings ask for different
// ones), and different ones are chained with " && ". Text to paste in a
// file (a requirements line, a resolutions block) stays per location, and
// so does the command of test data.
func Sites(items []Item, repos []walk.Repo, machine string, now time.Time) ([]contract.Site, []string) {
	byRoot := map[string]walk.Repo{}
	for _, r := range repos {
		byRoot[r.Root] = r
	}
	worktrees := map[string][]string{}
	for _, r := range repos {
		if r.Worktree && r.MainRepo != "" {
			worktrees[r.MainRepo] = append(worktrees[r.MainRepo], r.Root)
		}
	}

	type acc struct {
		site   contract.Site
		shells map[string]*shell
		order  []string
		fixes  map[string]bool
	}
	sites := map[string]*acc{}
	ids := make([]string, len(items))
	for i, it := range items {
		m := machine
		if it.Loc.Machine != "" {
			m = it.Loc.Machine
		}
		s := siteOf(it, byRoot, worktrees, m, now)
		a := sites[s.ID]
		if a == nil {
			a = &acc{site: s, shells: map[string]*shell{}, fixes: map[string]bool{}}
			sites[s.ID] = a
		}
		ids[i] = s.ID
		sh := it.Plan.sh
		if sh == nil || it.TestData {
			continue
		}
		a.fixes[it.Finding] = true
		k := sh.key()
		cur := a.shells[k]
		if cur == nil {
			c := *sh
			c.args = slices.Clone(sh.args)
			a.shells[k] = &c
			a.order = append(a.order, k)
			continue
		}
		cur.args = mergeArgs(cur.args, sh.args)
	}

	out := make([]contract.Site, 0, len(sites))
	for _, a := range sites {
		if len(a.shells) > 0 {
			sort.Slice(a.order, func(i, j int) bool {
				x, y := a.shells[a.order[i]], a.shells[a.order[j]]
				if x.dir != y.dir {
					return x.dir < y.dir
				}
				return a.order[i] < a.order[j]
			})
			var parts, tpls []string
			for _, k := range a.order {
				sh := a.shells[k]
				sort.Slice(sh.args, func(i, j int) bool { return sh.args[i].name < sh.args[j].name })
				parts = append(parts, sh.text())
				tpls = append(tpls, sh.template)
			}
			tpl := tpls[0]
			if len(slices.Compact(slices.Sorted(slices.Values(tpls)))) > 1 {
				tpl = "combined"
			}
			a.site.Command = &contract.Command{Template: tpl, Text: strings.Join(parts, " && "), Fixes: len(a.fixes)}
		}
		out = append(out, a.site)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].Path < out[j].Path
	})
	return out, ids
}

// mergeArgs adds b's packages to a, keeping the highest version of each.
func mergeArgs(a, b []arg) []arg {
	for _, x := range b {
		i := slices.IndexFunc(a, func(y arg) bool { return y.name == x.name && y.sep == x.sep })
		if i < 0 {
			a = append(a, x)
			continue
		}
		if x.version == "" {
			continue
		}
		eco := x.eco
		if eco == "Go" {
			c, err := match.Compare(eco, "v"+x.version, "v"+a[i].version)
			if err == nil && c > 0 {
				a[i] = x
			}
			continue
		}
		if c, err := match.Compare(eco, x.version, a[i].version); err == nil && c > 0 {
			a[i] = x
		}
	}
	return a
}

// siteOf decides the site of an item.
func siteOf(it Item, repos map[string]walk.Repo, worktrees map[string][]string, machine string, now time.Time) contract.Site {
	loc := it.Loc
	s := contract.Site{Machine: machine}
	if loc.Source == "mcp-server" && it.Repo != "" {
		loc.Source = "" // a repo's .mcp.json: the repo's site
	}
	switch loc.Source {
	case "dpkg", "rpm", "apk", "running-kernel": // a server: one site, one command
		s.Kind, s.Path, s.Name = "server", loc.Path, machine
	case "server-config": // a server's file, for its posture
		s.Kind, s.Path, s.Name = "server", loc.Path, machine
	case "mcp-server": // an agent's own file: one site per file
		s.Kind, s.Path, s.Name = "system", loc.Path, loc.Manager
	case "homebrew-formula":
		s.Kind, s.Name = "formula", loc.Name
		s.Path = formulaPath(loc.Path, loc.Name)
	case "npm-global":
		top := globalParent(loc.Path)
		s.Kind, s.Name = "global", top
		p := filepath.ToSlash(loc.Path)
		s.Path = p[:strings.Index(p, "/node_modules/")+len("/node_modules/")] + top
	case "macos":
		s.Kind, s.Path, s.Name = "system", loc.Path, "macOS"
	case "mac-config": // a setting of this Mac, for its posture
		s.Kind, s.Path, s.Name = "system", loc.Path, "macOS"
	case "agent-config": // an AI agent's file outside the repos
		s.Kind, s.Path, s.Name = "system", loc.Path, loc.Name
	case "editor-extension": // the editor's extensions folder
		s.Kind, s.Path, s.Name = "app", filepath.Dir(loc.Path), loc.Manager
	case "homebrew-cask": // the cask's folder in the Caskroom
		s.Kind, s.Path, s.Name = "app", filepath.Dir(loc.Path), loc.Name
	case "macos-app":
		s.Kind, s.Path = "app", loc.Path
		s.Name = strings.TrimSuffix(filepath.Base(loc.Path), ".app")
	case "runtime":
		s.Kind, s.Path = "global", loc.Path
		s.Name = map[string]string{"Node": "node", "CPython": "python", "Go": "go"}[loc.Ecosystem] + " " + filepath.Base(loc.Path)
		if loc.Manager != "" {
			s.Name = loc.Manager + " " + s.Name
		}
	case "pipx", "uv-tool":
		s.Kind, s.Name = "global", loc.Owner
		p := filepath.ToSlash(loc.Path)
		// <environment>/lib/python3.12/site-packages/…
		if i := strings.LastIndex(p, "/"+loc.Owner+"/lib/python3"); i >= 0 && loc.Owner != "" {
			s.Path = p[:i+1+len(loc.Owner)]
		} else {
			s.Path = filepath.Dir(loc.Path)
		}
	case "cargo-install":
		s.Kind, s.Name = "global", loc.Name
		s.Path = filepath.Join(filepath.Dir(loc.Path), "bin", loc.Owner)
	case "gem-installed":
		s.Kind, s.Path = "global", loc.Owner
		s.Name = "gems " + filepath.Base(loc.Owner)
		if loc.Manager != "" {
			s.Name = loc.Manager + " " + s.Name
		}
	case "pypi-installed", "go-binary":
		s.Kind = "global"
		s.Path = filepath.Dir(loc.Path)
		if loc.Source == "go-binary" {
			s.Path = loc.Path
		}
		s.Name = filepath.Base(s.Path)
	default:
		s.Kind = "repo"
		root := it.Repo
		if r, ok := repos[root]; ok && r.Worktree && r.MainRepo != "" {
			root = r.MainRepo
		}
		if root == "" {
			// A folder with lockfiles outside any repo: active by the
			// lockfile's own change time.
			s.Path = filepath.Dir(loc.Path)
			active := !it.ModTime.IsZero() && now.Sub(it.ModTime) <= walk.ActiveWindow
			s.Active = &active
		} else {
			s.Path = root
			active := false
			if r, ok := repos[root]; ok {
				active = r.Active
			}
			s.Active = &active
			wt := slices.Clone(worktrees[root])
			sort.Strings(wt)
			s.Worktrees = wt
		}
		s.Name = filepath.Base(s.Path)
	}
	h := sha256.Sum256([]byte(machine + "\x00" + s.Kind + "\x00" + s.Path))
	s.ID = "S-" + hex.EncodeToString(h[:])[:10]
	return s
}

// formulaPath is the formula's folder in the Cellar, above its versions.
func formulaPath(p, name string) string {
	p = filepath.ToSlash(p)
	if i := strings.Index(p, "/Cellar/"+name+"/"); i >= 0 {
		return p[:i+len("/Cellar/"+name)]
	}
	return filepath.Dir(p)
}
