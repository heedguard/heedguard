package scan

// Reading again only what changed: some lockfiles, manifests or global
// folders. The rest comes from the last scan, and the result is the one a
// whole scan would give for them.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/agents"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/walk"
)

// PathsReport is what Paths did.
type PathsReport struct {
	// Report is nil when nothing asked for is something a scan reads: no
	// file was changed.
	*Report
	// Unread are the paths that could not be read: they stay as the last
	// scan saw them. Ignored are those a scan does not read.
	Unread, Ignored []string
}

// Paths reads again the lockfiles, manifests and global folders at these
// absolute paths, new, changed or deleted, and updates findings.json by the
// rules of a scan. The paths are not trusted: only what a whole scan would
// read is read. It returns ErrNoInput when a whole scan is needed instead.
//
// The counts of files that cannot be verified, such as Gradle builds without
// a lockfile, stay as they were: they are of the whole tree.
func Paths(st *store.Store, db *advisories.DB, env inventory.Env, cfg contract.Config, paths []string, now func() time.Time, o Options) (*PathsReport, error) {
	if err := st.Lock(); err != nil {
		return nil, err
	}
	defer st.Unlock()
	doc, err := findings.Read(st)
	if err != nil {
		return nil, err
	}
	in, err := Load(st.Paths.Cache)
	if err != nil {
		return nil, err
	}
	if doc == nil || in == nil || in.Manifests == nil {
		return nil, ErrNoInput
	}
	c := in.rereadPaths(env, cfg, paths, now())
	in.datePublished(env, cfg.Checks.RecentDays, now())
	rep := &PathsReport{Unread: c.unread, Ignored: c.ignored}
	if len(c.files) == 0 && !c.globals && !c.pins {
		return rep, nil
	}
	o.wanted = c.newIn(in)
	o.Now, o.changes = now(), changesSince(c.before.Versions(), &Input{Packages: c.after(in)})
	rep.Report, err = in.rematch(st, db, doc, c.before.Packages, o, c.has)
	if err != nil {
		return nil, err
	}
	return rep, nil
}

// reread is what Paths read again.
type reread struct {
	files           map[string]bool // lockfiles and manifests, also those gone
	globals         bool            // everything installed outside repos
	pins            bool            // what asks for Volta's runtimes
	before          Input           // the packages replaced
	unread, ignored []string
}

// replaces reports whether a package was read again, and not only what pins
// it.
func (c *reread) replaces(p *Package) bool {
	return c.has(p) && (c.globals || fromLockfile(p.Source))
}

// has reports whether a package is to be matched again.
func (c *reread) has(p *Package) bool {
	switch {
	case p.Machine != "" || p.Source == mcpSource:
		return false
	case fromLockfile(p.Source):
		return c.files[p.Path]
	}
	return c.globals || c.pins && p.Source == "runtime" && p.Manager == "volta"
}

// newIn are the ecosystems, among those of OSV, with a package or a version
// that was nowhere on this Mac before. This match has only the copy of the
// advisories there is: state.json keeps them in advisories_wanted for the
// scheduled run to ask for what was published since.
func (c *reread) newIn(in *Input) []string {
	type version struct{ eco, name, version string }
	had := map[version]bool{}
	for _, p := range c.before.Packages {
		had[version{p.Ecosystem, p.Name, p.Version}] = true
	}
	var fresh []version
	for i := range in.Packages {
		p := &in.Packages[i]
		if v := (version{p.Ecosystem, p.Name, p.Version}); !c.replaces(p) {
			had[v] = true
		} else {
			fresh = append(fresh, v)
		}
	}
	var out []string
	for _, v := range fresh {
		if !had[v] && slices.Contains(advisories.Ecosystems, v.eco) && !slices.Contains(out, v.eco) {
			out = append(out, v.eco)
		}
	}
	slices.Sort(out)
	return out
}

func (c *reread) after(in *Input) []Package {
	var out []Package
	for i := range in.Packages {
		if c.replaces(&in.Packages[i]) {
			out = append(out, in.Packages[i])
		}
	}
	return out
}

// rereadPaths replaces in the input what is at the paths.
func (in *Input) rereadPaths(env inventory.Env, cfg contract.Config, paths []string, now time.Time) *reread {
	c := &reread{files: map[string]bool{}, before: Input{Packages: []Package{}}}
	roots, skip := Roots(env.Home, cfg)
	globals := inventory.GlobalDirs(env)

	// The files to read, and whether each was asked for or comes with it.
	asked := map[string]bool{}
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			c.ignored = append(c.ignored, p)
			continue
		}
		p = filepath.Clean(p)
		global := walk.Within(p, globals)
		if !global {
			p = inRoot(p, roots)
		}
		if global && unreadable(p, cfg) {
			c.unread = append(c.unread, p)
			continue
		}
		c.globals = c.globals || global
		eco, _, ok := walk.IsCandidate(filepath.Base(p))
		if !ok {
			if !global {
				c.ignored = append(c.ignored, p)
			}
			continue
		}
		asked[p] = !global
		if inventory.ReadsLockfile(filepath.Base(p)) {
			continue
		}
		// A manifest says how the packages of its lockfile are used, and
		// that is beside it or, in a workspace, above.
		for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
			for _, name := range walk.Names(eco) {
				if l := filepath.Join(dir, name); inventory.ReadsLockfile(name) && !asked[l] {
					asked[l] = false
				}
			}
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}

	found, out := in.walkOnly(env, cfg, roots, skip, asked, now)
	known := map[string]bool{}
	for i := range in.Packages {
		if p := &in.Packages[i]; p.Machine == "" && fromLockfile(p.Source) {
			known[p.Path] = true
		}
	}
	var fresh Input
	for p, wanted := range asked {
		f, ok := found[p]
		_, err := os.Lstat(p)
		switch {
		case walk.Within(p, out) || (ok || err != nil) && unreadable(p, cfg):
			if wanted || known[p] {
				c.unread = append(c.unread, p)
			}
			continue
		case !ok && err == nil:
			// It is there, but the walk does not get to it: it is
			// excluded, or behind a link. Whatever the last scan had of
			// it is left to the next one.
			if wanted {
				c.ignored = append(c.ignored, p)
			}
			continue
		case !ok && !known[p] && !slices.Contains(in.Manifests, p):
			continue // gone, and nothing was known of it
		}
		if ok && inventory.ReadsLockfile(filepath.Base(p)) {
			// One at a time, to know which one fails: a lockfile that its
			// package manager is still writing keeps what it had.
			r := inventory.Collect(env, []inventory.Collector{inventory.Lockfiles{Files: []walk.Candidate{f}}})
			if len(r.Unread) > 0 {
				c.unread = append(c.unread, p)
				continue
			}
			fresh.add(r, found)
		}
		c.files[p] = true
		if filepath.Base(p) == "package.json" {
			c.pins = true
			in.Manifests = slices.DeleteFunc(in.Manifests, func(m string) bool { return m == p })
			if ok {
				in.Manifests = append(in.Manifests, p)
			}
		}
	}
	slices.Sort(in.Manifests)
	slices.Sort(c.unread)
	slices.Sort(c.ignored)

	if c.globals {
		var g Input
		g.add(inventory.Collect(env, append(inventory.Collectors(), inventory.Installed{})), nil)
		g.defaultPins(env)
		g.pythonPins(env, in.PythonEnvs)
		g.packagePins()
		fresh.Packages = append(fresh.Packages, g.Packages...)
		c.pins = true
		in.NotVerif = slices.DeleteFunc(in.NotVerif, func(n contract.NotVerifiable) bool {
			return n.Machine == Local && (n.Check == "global:pnpm" || n.Check == "gems:system-ruby" || strings.HasPrefix(n.Check, "extensions:"))
		})
		in.NotVerif = append(in.NotVerif, globalsNotVerifiable(env)...)
	}
	in.reread = c.files
	in.Packages = slices.DeleteFunc(in.Packages, func(p Package) bool {
		if !c.replaces(&p) {
			return false
		}
		if walk.Within(p.Path, in.Unread) {
			in.Carried--
		}
		c.before.Packages = append(c.before.Packages, p)
		return true
	})
	in.Carried = max(in.Carried, 0)
	// A lockfile the last scan could not read is no longer unread.
	in.Unread = slices.DeleteFunc(in.Unread, func(p string) bool { return c.files[p] })
	in.NotVerif = slices.DeleteFunc(in.NotVerif, func(n contract.NotVerifiable) bool {
		return n.Machine == Local && n.Check == "lockfile" && c.files[n.Detail]
	})
	in.Packages = append(in.Packages, fresh.Packages...)
	if c.pins {
		manifests := map[string]walk.Candidate{}
		for _, m := range in.Manifests {
			manifests[m] = walk.Candidate{Path: m}
		}
		in.voltaPins(env.VoltaHome, manifests, in.Manifests != nil && in.Status == "ok" && !unreadFolder(in.Unread))
	}
	return c
}

// walkOnly finds these files as a scan would, so that its exclusions hold,
// and brings the repos they are in up to date. out are the files and folders
// out of its reach.
func (in *Input) walkOnly(env inventory.Env, cfg contract.Config, roots []walk.Root, skip []string, files map[string]bool, now time.Time) (found map[string]walk.Candidate, out []string) {
	only := make([]string, 0, len(files))
	for p := range files {
		only = append(only, p)
	}
	found = map[string]walk.Candidate{}
	if len(only) == 0 {
		return found, nil
	}
	w := walk.Walk(roots, walk.Options{Now: now, Skip: skip, Only: only})
	for _, f := range w.Candidates {
		found[f.Path] = f
	}
	for _, e := range w.PythonEnvs {
		if !slices.Contains(in.PythonEnvs, e) {
			in.PythonEnvs = append(in.PythonEnvs, e)
		}
	}
	for _, r := range w.Repos {
		if !slices.ContainsFunc(in.Repos, func(x walk.Repo) bool { return x.Root == r.Root }) {
			// A worktree is as active as the repo it belongs to.
			r.Active = r.Active || slices.ContainsFunc(in.Repos, func(x walk.Repo) bool {
				return x.Active && r.Worktree && r.MainRepo != "" && (x.Root == r.MainRepo || x.MainRepo == r.MainRepo)
			})
			at := r.LastActivity
			r.LastActivity = time.Time{}
			in.Repos = append(in.Repos, r)
			r.LastActivity = at
		}
		in.touched(walk.Candidate{Repo: r.Root, ModTime: r.LastActivity}, now)
	}
	slices.SortFunc(in.Repos, func(a, b walk.Repo) int { return strings.Compare(a.Root, b.Root) })

	// The lockfiles of the enabled Claude Code plugins, in a folder that the
	// walk skips.
	left := slices.ContainsFunc(only, func(p string) bool {
		_, err := os.Lstat(p)
		return err == nil && found[p].Path == "" && walk.Within(p, []string{filepath.Join(env.Home, ".claude")})
	})
	if left {
		var repos []string
		for _, r := range in.Repos {
			repos = append(repos, r.Root)
		}
		var pr []walk.Root
		for _, d := range agents.Check(agents.Env{Home: env.Home, Managed: env.ClaudeManaged, Repos: repos}).PluginDirs {
			pr = append(pr, walk.Root{Path: d})
		}
		for _, f := range walk.Walk(pr, walk.Options{Now: now, Only: only}).Candidates {
			if _, ok := found[f.Path]; !ok {
				f.Repo, f.ModTime = "", now
				found[f.Path] = f
			}
		}
	}
	return found, slices.Concat(w.Denied, w.Unreadable, w.CloudOnly)
}

// inRoot is a path in the form the walk gives it. What is below a watched
// folder is named by the folder that this one points to; a path from
// elsewhere may lead there through a link. Below a root no link is followed.
func inRoot(p string, roots []walk.Root) string {
	for _, r := range roots {
		real, _ := walk.Missing(r.Path)
		if walk.Within(p, []string{real}) {
			return p
		}
		if rel, err := filepath.Rel(r.Path, p); err == nil && real != r.Path && walk.Within(p, []string{filepath.Clean(r.Path)}) {
			return filepath.Join(real, rel)
		}
	}
	dir, _ := walk.Missing(filepath.Dir(p))
	return filepath.Join(dir, filepath.Base(p))
}
