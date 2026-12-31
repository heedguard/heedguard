package scan

// Checking findings again: after a fix, only what those findings are
// about is read, and the rest comes from the last scan. A location of the
// same package that the last scan did not see is left to the next one.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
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
	"github.com/heedguard/heedguard/internal/macos"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/walk"
)

// ErrNoInput is returned when there is no earlier scan to start from: a full
// one is needed.
var ErrNoInput = errors.New("no earlier scan to check against")

// recheck is what the findings to check are about.
type recheck struct {
	subjects map[subject]bool
	paths    map[string]bool // of this Mac
	rules    map[string]bool // posture rules of this Mac
	servers  []string
	apps     bool // what is outdated: every cask and app
	runtimes bool // what has no support: every runtime
}

// recheckOf finds the findings in findings.json.
func recheckOf(doc *contract.Findings, ids []string) (*recheck, error) {
	c := &recheck{subjects: map[subject]bool{}, paths: map[string]bool{}, rules: map[string]bool{}}
	machine := func(id string) {
		if id != "" && id != Local && !slices.Contains(c.servers, id) {
			c.servers = append(c.servers, id)
		}
	}
	for _, id := range ids {
		i := slices.IndexFunc(doc.Findings, func(f contract.Finding) bool { return f.ID == id })
		if i < 0 {
			return nil, fmt.Errorf("no finding %s in the last scan", id)
		}
		f := &doc.Findings[i]
		machine(f.Machine)
		for _, l := range f.Locations {
			machine(l.Machine)
			if l.Machine == Local {
				c.paths[l.Path] = true
			}
		}
		switch f.Kind {
		case "posture":
			if f.Machine == Local {
				c.rules[f.Check] = true
			}
		case "outdated":
			c.apps = true
		case "eol":
			c.runtimes = true
		default:
			c.subjects[subject{f.Ecosystem, advisories.Normalize(f.Ecosystem, f.Package)}] = true
		}
	}
	return c, nil
}

// has reports whether a package of this Mac is one to read again: at the
// findings' files, or wherever it is installed.
func (c *recheck) has(p *Package) bool {
	if p.Machine != "" {
		return false
	}
	if fromLockfile(p.Source) || p.Source == mcpSource {
		return c.paths[p.Path] && c.subjects[subject{p.Ecosystem, advisories.Normalize(p.Ecosystem, p.Name)}]
	}
	switch {
	case c.apps && (p.Ecosystem == "Homebrew-cask" || p.Ecosystem == "macOS-app"):
		return true
	case c.runtimes && (p.Source == "runtime" || p.Source == "homebrew-formula" && eolFormulaRe.MatchString(p.Name)):
		return true
	case c.rules[macos.RuleSupported] && p.Ecosystem == advisories.MacOS:
		return true
	}
	return c.subjects[subject{p.Ecosystem, advisories.Normalize(p.Ecosystem, p.Name)}]
}

// Recheck reads again what the findings with these IDs are about and
// updates findings.json by the rules of a scan. The dates of the last scan
// stay: they are those of everything else. A file that cannot be read keeps
// what the last scan saw in it, and its path is returned.
func Recheck(ctx context.Context, st *store.Store, db *advisories.DB, env inventory.Env, cfg contract.Config, ids []string, now func() time.Time, o Options) (rep *Report, unread []string, err error) {
	doc, err := findings.Read(st)
	if err != nil {
		return nil, nil, err
	}
	if doc == nil {
		return nil, nil, ErrNoInput
	}
	c, err := recheckOf(doc, ids)
	if err != nil {
		return nil, nil, err
	}
	// The servers first: the lock is not held while they answer.
	var remote Input
	if len(c.servers) > 0 {
		for _, s := range c.servers {
			if !slices.ContainsFunc(cfg.Servers, func(x contract.Server) bool { return x.Alias == s }) {
				return nil, nil, fmt.Errorf("%s is no longer among your servers", s)
			}
		}
		remote.CollectServers(ctx, c.servers, now)
		for _, s := range remote.Servers {
			if s.Status != "ok" {
				return nil, nil, fmt.Errorf("could not read %s: %s", s.ID, s.Error)
			}
		}
	}

	if err := st.Lock(); err != nil {
		return nil, nil, err
	}
	defer st.Unlock()
	in, err := Load(st.Paths.Cache)
	if err != nil {
		return nil, nil, err
	}
	if in == nil {
		return nil, nil, ErrNoInput
	}
	dates := in.published()
	was := []Package{} // what is read again, as it was
	for i := range in.Packages {
		if c.has(&in.Packages[i]) {
			was = append(was, in.Packages[i])
		}
	}
	unread = in.rereadLocal(env, cfg, c, now())
	in.setPublished(dates)
	in.replaceServers(remote)
	o.Now, o.Read = now(), map[string]bool{}
	for _, s := range c.servers {
		o.Read[s] = true
	}
	rep, err = in.rematch(st, db, doc, was, o, func(p *Package) bool { return c.has(p) || o.Read[p.Machine] })
	if err != nil {
		return nil, nil, err
	}
	return rep, unread, nil
}

// rematch matches an input that was read again in part and saves it, with
// the lock taken. The match needs only the packages read now and those of
// the findings. replaced is as in remember.
func (in *Input) rematch(st *store.Store, db *advisories.DB, doc *contract.Findings, replaced []Package, o Options, read func(*Package) bool) (*Report, error) {
	sortPackages(in.Packages)
	in.Counts = map[string]int{}
	for i := range in.Packages {
		in.Counts[in.Packages[i].Ecosystem]++
	}
	scope, err := ScopeFor(st, db, nil, nil)
	if err != nil {
		return nil, err
	}
	if err := in.remember(st, doc, replaced, o.Now, o.Now); err != nil {
		return nil, err
	}
	part := *in
	part.Packages = nil
	o.Full, o.remembered = false, true
	for i := range in.Packages {
		p := &in.Packages[i]
		if read(p) || scope.Has(p.Ecosystem, p.Name, p.Path, p.Version) {
			part.Packages = append(part.Packages, *p)
		}
	}
	// The whole inventory is written for the next update to match what was
	// read now, but only after this match. It is encoded before, so that its
	// memory is free meanwhile: with it, the limit leaves so little room that
	// most of the time goes in collecting garbage.
	saved, err := in.encode()
	if err != nil {
		return nil, err
	}
	in.Packages = nil
	rep, err := evaluate(st, db, &part, o)
	if err != nil {
		return nil, err
	}
	if err := saveInput(st.Paths.Cache, saved); err != nil {
		return nil, err
	}
	return rep, nil
}

// rereadLocal replaces in the input what the findings are about on this
// Mac. It returns the files it could not read.
func (in *Input) rereadLocal(env inventory.Env, cfg contract.Config, c *recheck, now time.Time) (unread []string) {
	kept := map[string]bool{} // paths that cannot be read now
	in.reread = map[string]bool{}
	for p := range c.paths {
		if unreadable(p, cfg) {
			kept[p] = true
			unread = append(unread, p)
		} else {
			in.reread[p] = true
		}
	}

	// Where each package came from says what to read.
	cands := map[string]walk.Candidate{}
	var pyEnvs []string
	was := map[string][]Package{} // of each lockfile
	installed, config := c.apps || c.runtimes || c.rules[macos.RuleSupported], false
	in.Packages = slices.DeleteFunc(in.Packages, func(p Package) bool {
		if !c.has(&p) || kept[p.Path] {
			return false
		}
		switch {
		case fromLockfile(p.Source):
			cands[p.Path] = candidateOf(p)
			was[p.Path] = append(was[p.Path], p)
		case p.Source == mcpSource:
			config = true
		default:
			installed = true
			// What a runtime is pinned by is looked at again.
			for _, pin := range p.PinnedBy {
				if pin.Kind == inventory.PinVoltaProject {
					m := filepath.Join(pin.Path, "package.json")
					cands[m] = walk.Candidate{Path: m}
				}
				if pin.Kind == contract.PinPythonEnv {
					pyEnvs = append(pyEnvs, pin.Path)
				}
			}
		}
		return true
	})

	var cs []inventory.Collector
	if installed {
		cs = append(inventory.Collectors(), inventory.Installed{})
	}
	var files []walk.Candidate
	for p, f := range cands {
		if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() && filepath.Base(p) != "package.json" {
			files = append(files, f)
			in.touched(f, now)
		}
	}
	if len(files) > 0 {
		slices.SortFunc(files, func(a, b walk.Candidate) int { return strings.Compare(a.Path, b.Path) })
		cs = append(cs, inventory.Lockfiles{Files: files})
	}
	r := inventory.Collect(env, cs)
	// A broken lockfile, or one still being written, keeps what it had.
	for _, p := range r.Unread {
		kept[p] = true
		delete(in.reread, p)
		unread = append(unread, p)
		in.Packages = append(in.Packages, was[p]...)
	}
	slices.Sort(unread)

	isConfig := func(f agents.Failure) bool { return c.rules[f.Rule] && c.paths[f.Path] && !kept[f.Path] }
	if config = config || slices.ContainsFunc(in.Posture, isConfig); config {
		var repos []string
		for _, rp := range in.Repos {
			for p := range c.paths {
				if walk.Within(p, []string{rp.Root}) {
					repos = append(repos, rp.Root)
					break
				}
			}
		}
		ar := agents.Check(agents.Env{Home: env.Home, Managed: env.ClaudeManaged, Repos: repos})
		addMCP(r, cands, ar)
		in.Posture = slices.DeleteFunc(in.Posture, isConfig)
		for _, f := range ar.Failures {
			if isConfig(f) {
				in.Posture = append(in.Posture, f)
			}
		}
		slices.SortStableFunc(in.Posture, func(a, b agents.Failure) int {
			return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Fix, b.Fix))
		})
	}
	if env.MacPosture && slices.ContainsFunc(in.Mac, func(x inventory.Check) bool { return c.rules[x.Rule] }) {
		mac, sharing := macos.Posture()
		in.Mac = slices.DeleteFunc(in.Mac, func(x inventory.Check) bool { return c.rules[x.Rule] })
		for _, x := range mac {
			if c.rules[x.Rule] {
				in.Mac = append(in.Mac, x)
			}
		}
		if c.rules[macos.RuleSharing] {
			in.MacSharing = sharing
		}
	}

	var fresh Input
	fresh.add(r, cands)
	// Every project, not only those that asked for it before: a new one may.
	for _, m := range in.Manifests {
		if _, ok := cands[m]; !ok {
			cands[m] = walk.Candidate{Path: m}
		}
	}
	fresh.voltaPins(env.VoltaHome, cands, in.Manifests != nil && in.Status == "ok" && !unreadFolder(in.Unread))
	fresh.defaultPins(env)
	fresh.pythonPins(env, pyEnvs)
	fresh.packagePins()
	for _, p := range fresh.Packages {
		if c.has(&p) && !kept[p.Path] {
			in.Packages = append(in.Packages, p)
		}
	}
	return unread
}

// candidateOf is the lockfile of a package as the walk would give it. One
// outside every repo, such as a plugin's, keeps its time (Collect).
func candidateOf(p Package) walk.Candidate {
	c := walk.Candidate{Path: p.Path, Repo: p.Repo, ModTime: p.ModTime, PathIssue: p.PathIssue}
	if info, err := os.Lstat(p.Path); err == nil && info.ModTime().After(c.ModTime) {
		c.ModTime = info.ModTime()
	}
	return c
}

// touched makes the repo of a lockfile that just changed active, with its
// worktrees, as the walk does.
func (in *Input) touched(f walk.Candidate, now time.Time) {
	i := slices.IndexFunc(in.Repos, func(r walk.Repo) bool { return r.Root == f.Repo })
	if i < 0 || !f.ModTime.After(in.Repos[i].LastActivity) {
		return
	}
	in.Repos[i].LastActivity = f.ModTime
	if !f.ModTime.After(now.Add(-walk.ActiveWindow)) {
		return
	}
	group := func(r walk.Repo) string {
		if r.Worktree && r.MainRepo != "" {
			return r.MainRepo
		}
		return r.Root
	}
	g := group(in.Repos[i])
	for j := range in.Repos {
		if group(in.Repos[j]) == g {
			in.Repos[j].Active = true
		}
	}
}

// unreadable reports whether a path is out of reach, rather than gone: on a
// disk that is not connected, without permission or only in iCloud.
func unreadable(path string, cfg contract.Config) bool {
	if !filepath.IsAbs(path) {
		return false // "System Settings › …"
	}
	if walk.CloudOnly(path) {
		return true
	}
	// Opening a pipe would wait for its other end.
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() && !info.IsDir() {
		return false
	}
	f, err := os.Open(path)
	if err == nil {
		f.Close()
		return false
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return true
	}
	for _, w := range cfg.WatchedFolders {
		if p, missing := walk.Missing(w.Path); missing && walk.Within(path, []string{filepath.Clean(w.Path), p}) {
			return true
		}
	}
	return false
}

// replaceServers puts the servers just read in place of their last read.
func (in *Input) replaceServers(remote Input) {
	for _, s := range remote.Servers {
		in.Packages = slices.DeleteFunc(in.Packages, func(p Package) bool { return p.Machine == s.ID })
		if i := slices.IndexFunc(in.Servers, func(x ServerScan) bool { return x.ID == s.ID }); i >= 0 {
			in.Servers[i] = s
		} else {
			in.Servers = append(in.Servers, s)
		}
	}
	in.Packages = append(in.Packages, remote.Packages...)
}
