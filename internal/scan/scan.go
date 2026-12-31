// Package scan runs the engine's pipeline on this Mac: it
// collects the inventory, matches it against the local advisories, plans the
// fixes, advances the findings' life cycle, applies the user's decisions and
// writes findings.json, decisions.json, state.json and the activity log.
//
// It works in two halves. Collect reads the machine and returns an Input,
// which is saved in the cache so that an advisory update can match again
// without walking the disk (Evaluate). An update loads only the packages
// whose findings can change (LoadScoped), so that its memory does not grow
// with the inventory.
package scan

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/agents"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/decisions"
	"github.com/heedguard/heedguard/internal/depscope"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/identity"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/macos"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/outdated"
	"github.com/heedguard/heedguard/internal/reason"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/walk"
)

// Local is the machine ID of this Mac.
const Local = "local"

// inputVersion is the format of the saved Input. A file of another version
// is ignored: the next scan writes it again.
const inputVersion = 7

// InputFile is where the last Input is kept, in the cache folder: it holds
// the inventory, so it is 0600 like everything the engine writes.
const InputFile = "scan-input.json.gz"

// Input is what one scan read from the machine: enough to match and plan
// fixes again without reading it.
type Input struct {
	Version   int                      `json:"version"`
	Machine   string                   `json:"machine"`
	Name      string                   `json:"name"`
	StartedAt time.Time                `json:"started_at"`
	ReadAt    time.Time                `json:"read_at"`
	Status    string                   `json:"status"` // ok, partial
	Error     string                   `json:"error,omitempty"`
	Packages  []Package                `json:"packages"`
	Repos     []walk.Repo              `json:"repos"`
	NotVerif  []contract.NotVerifiable `json:"not_verifiable"`
	Errors    []string                 `json:"errors,omitempty"`
	Rejected  int                      `json:"rejected"`
	// Unread are the folders and lockfiles this scan could not read, and
	// Excluded the folders the user left out. Carried is how many of the
	// packages are from an earlier scan, because they are in Unread
	// (CarryUnread).
	Unread   []string `json:"unread,omitempty"`
	Excluded []string `json:"excluded,omitempty"`
	Carried  int      `json:"carried,omitempty"`
	// Posture are the failed rules of the AI agents' configuration.
	Posture []agents.Failure `json:"posture,omitempty"`
	// Mac are this Mac's posture rules but C6, which needs the advisories,
	// and MacSharing its Sharing services that are on.
	Mac        []inventory.Check `json:"mac,omitempty"`
	MacSharing []string          `json:"mac_sharing,omitempty"`
	// Servers are the servers this scan tried to read.
	Servers []ServerScan `json:"servers,omitempty"`
	// Counts are the packages per ecosystem, so that an update knows what
	// is installed without loading every package.
	// They describe the whole input also when it was loaded in part.
	Counts map[string]int `json:"counts"`
	// Manifests are the package.json files and PythonEnvs the virtual
	// environments the walk saw: what pins a runtime (Paths). nil in an input
	// saved before they were kept.
	Manifests  []string `json:"manifests"`
	PythonEnvs []string `json:"python_envs"`
	// PastEcosystems are those of the history, so that an update still
	// downloads the advisories of an ecosystem with nothing left installed.
	PastEcosystems []string `json:"past_ecosystems,omitempty"`
	// past is the history that this match is about, and scope the part of
	// the inventory that was loaded, nil for all of it.
	past  []Package
	scope *Scope
	// watch is what LookForChanges compares with after this scan.
	watch *watchList
	// reread are the paths in Unread that were read later on their own
	// (Recheck).
	reread map[string]bool
}

// Package is one installed version at one place, with what the fix
// templates need to know about it.
type Package struct {
	Ecosystem string         `json:"ecosystem"`
	Name      string         `json:"name"`
	Version   string         `json:"version"`
	Path      string         `json:"path"`
	Source    string         `json:"source"`
	Manager   string         `json:"manager,omitempty"`
	Tap       string         `json:"tap,omitempty"`
	Owner     string         `json:"owner,omitempty"`
	Tool      string         `json:"tool,omitempty"`
	Format    string         `json:"format,omitempty"`
	Entry     depscope.Entry `json:"entry"`
	Repo      string         `json:"repo,omitempty"`
	ModTime   time.Time      `json:"mod_time,omitempty"`
	PathIssue string         `json:"path_issue,omitempty"`
	// Of an app, for what is outdated.
	Title     string `json:"title,omitempty"`
	Kind      string `json:"kind,omitempty"`
	BuildOnly bool   `json:"build_only,omitempty"`
	// Of a server's package: the alias, and the server's packages
	// to upgrade (those built from the source package it is matched by).
	Machine  string   `json:"machine,omitempty"`
	Binaries []string `json:"binaries,omitempty"`
	// Exposed: one of its binaries belongs to a process listening on a
	// non-local interface, or is sshd's.
	Exposed bool `json:"exposed,omitempty"`
	// PinnedBy: of a runtime, what asks for its version.
	PinnedBy []contract.Pin `json:"pinned_by,omitempty"`
	// Default and Installed: of a Volta runtime, its manager's default
	// version and those it has. Installed is also of a formula, and Kept
	// says that Homebrew does not clean this version of it up.
	Default   string   `json:"default,omitempty"`
	Installed []string `json:"installed,omitempty"`
	Kept      bool     `json:"kept,omitempty"`
	// Unneeded is the folder that could be removed with this in it: a
	// formula nothing needs, or the Volta runtime nothing asks for that it
	// is or is inside. Newer is a later release of that runtime's line
	// that is installed too.
	Unneeded string `json:"unneeded,omitempty"`
	Newer    string `json:"newer,omitempty"`
	// Since is the day (local, YYYY-MM-DD) of the first scan that saw this
	// version here, in the ecosystems the history covers. Until, only of
	// what is gone, that of the last one.
	Since string `json:"since,omitempty"`
	// Published is when this version was, only if that is recent and known.
	Published time.Time `json:"published,omitzero"`
	Until     string    `json:"until,omitempty"`
}

// Roots are the folders walked: home, unless empty, and the watched folders
// outside it; skip are the folders never entered: those of walk.HomeSkips
// and the excluded ones.
func Roots(home string, cfg contract.Config) (roots []walk.Root, skip []string) {
	if home != "" {
		roots = append(roots, walk.Root{Path: home})
		skip = walk.HomeSkips(home)
	}
	for _, f := range cfg.WatchedFolders {
		// A config.json not yet migrated may still list folders in home.
		if home != "" && (f.Path == home || strings.HasPrefix(f.Path, home+string(filepath.Separator))) {
			continue
		}
		roots = append(roots, walk.Root{Path: f.Path, Exclude: f.Exclude})
	}
	return roots, append(skip, cfg.ExcludedFolders...)
}

// Collect reads this Mac: the installed software and the lockfiles under
// home and the watched folders, with their dependency scope.
func Collect(env inventory.Env, cfg contract.Config, host string, now time.Time) Input {
	in := Input{Version: inputVersion, Machine: Local, Name: host, StartedAt: now, Status: "ok",
		Packages: []Package{}, Repos: []walk.Repo{}, NotVerif: []contract.NotVerifiable{}, Counts: map[string]int{},
		Manifests: []string{}, PythonEnvs: []string{}}
	in.Excluded = cfg.ExcludedFolders
	roots, skip := Roots(env.Home, cfg)
	in.watch = newWatchList(env, cfg)
	cands := map[string]walk.Candidate{}
	var files []walk.Candidate
	var pyEnvs []string
	cs := append(inventory.Collectors(), inventory.Installed{})
	if len(roots) > 0 {
		w := walk.Walk(roots, walk.Options{Now: now, Skip: skip, Track: true})
		in.watch.add(w.Seen)
		for _, c := range w.Candidates {
			cands[c.Path] = c
		}
		in.Repos, pyEnvs = w.Repos, w.PythonEnvs
		for _, e := range w.Errors {
			in.Errors = append(in.Errors, e)
			if strings.Contains(e, "limit reached") {
				in.Status, in.Error = "partial", e
			}
		}
		files = append(files, w.Candidates...)
		in.NotVerif = append(in.NotVerif, gradle(w.Candidates)...)
		// A watched folder macOS would not let us list: its lockfiles were
		// not read, which must not pass for none.
		for _, d := range w.Denied {
			in.NotVerif = append(in.NotVerif, contract.NotVerifiable{Machine: Local, Check: "folder", Reason: "not_permitted", Detail: d})
		}
		// Only in iCloud: reading would download it.
		for _, p := range w.CloudOnly {
			check := "folder"
			if _, _, ok := walk.IsCandidate(filepath.Base(p)); ok {
				check = "lockfile"
			}
			in.NotVerif = append(in.NotVerif, contract.NotVerifiable{Machine: Local, Check: check, Reason: "cloud_only", Detail: p})
		}
		for _, d := range w.Unreadable {
			in.NotVerif = append(in.NotVerif, contract.NotVerifiable{Machine: Local, Check: "folder", Reason: "unreadable", Detail: d})
		}
		in.Unread = slices.Concat(w.Denied, w.CloudOnly, w.Unreadable)
	}
	var repoRoots []string
	for _, rp := range in.Repos {
		repoRoots = append(repoRoots, rp.Root)
	}
	ar := agents.Check(agents.Env{Home: env.Home, Managed: env.ClaudeManaged, Repos: repoRoots})
	in.Posture, in.Errors = ar.Failures, append(in.Errors, ar.Errors...)
	if env.MacPosture {
		in.Mac, in.MacSharing = macos.Posture()
	}
	// The lockfiles of the enabled Claude Code plugins. A plugin in
	// use is active whatever the age of its files.
	if len(ar.PluginDirs) > 0 {
		var pr []walk.Root
		for _, d := range ar.PluginDirs {
			pr = append(pr, walk.Root{Path: d})
		}
		w := walk.Walk(pr, walk.Options{Now: now, Track: true})
		in.watch.Plugins = ar.PluginDirs
		in.watch.add(w.Seen)
		for _, c := range w.Candidates {
			if _, ok := cands[c.Path]; ok {
				continue
			}
			c.Repo, c.ModTime = "", now
			cands[c.Path] = c
			files = append(files, c)
		}
		in.Errors = append(in.Errors, w.Errors...)
	}
	if len(files) > 0 {
		cs = append(cs, inventory.Lockfiles{Files: files})
	}
	if n := denoLocks(files); n > 0 {
		in.NotVerif = append(in.NotVerif, fileCount("lockfile:deno", "unsupported", n))
	}
	r := inventory.Collect(env, cs)
	// A lockfile that could not be read keeps what it had (CarryUnread).
	for _, p := range r.Unread {
		in.NotVerif = append(in.NotVerif, contract.NotVerifiable{Machine: Local, Check: "lockfile", Reason: "unreadable", Detail: p})
	}
	in.Unread = append(in.Unread, r.Unread...)
	if n := len(r.Unpinned); n > 0 {
		in.NotVerif = append(in.NotVerif, fileCount("lockfile:requirements", "no_lockfile", n))
	}
	addMCP(r, cands, ar)
	if ar.Unpinned > 0 {
		in.NotVerif = append(in.NotVerif, detailed(contract.NotVerifiable{Machine: Local, Check: "mcp:unpinned", Reason: "unpinned"}, "count_mcp", strconv.Itoa(ar.Unpinned)))
	}
	in.NotVerif = append(in.NotVerif, globalsNotVerifiable(env)...)
	in.add(r, cands)
	for _, c := range files {
		if filepath.Base(c.Path) == "package.json" {
			in.Manifests = append(in.Manifests, c.Path)
		}
	}
	in.PythonEnvs = append(in.PythonEnvs, pyEnvs...)
	in.voltaPins(env.VoltaHome, cands, len(roots) > 0 && in.Status == "ok" && !unreadFolder(in.Unread))
	in.defaultPins(env)
	in.pythonPins(env, pyEnvs)
	in.packagePins()
	in.datePublished(env, cfg.Checks.RecentDays, now)
	in.missingRoots(roots)
	in.ReadAt = time.Now()
	if in.ReadAt.Before(now) {
		in.ReadAt = now
	}
	return in
}

// globalsNotVerifiable are the global packages that are seen and not read.
func globalsNotVerifiable(env inventory.Env) []contract.NotVerifiable {
	var out []contract.NotVerifiable
	if n := inventory.PNPMGlobals(env); n > 0 {
		out = append(out, detailed(contract.NotVerifiable{Machine: Local, Check: "global:pnpm", Reason: "unsupported"}, "count_packages", strconv.Itoa(n)))
	}
	for _, ed := range inventory.UnknownEditors(env) {
		out = append(out, detailed(contract.NotVerifiable{Machine: Local, Check: "extensions:" + ed.Folder, Reason: "unknown_editor"}, "count_extensions", strconv.Itoa(ed.Extensions)))
	}
	if n := inventory.SystemGems(env); n > 0 {
		out = append(out, detailed(contract.NotVerifiable{Machine: Local, Check: "gems:system-ruby", Reason: "system_ruby"}, "count_gems", strconv.Itoa(n)))
	}
	return out
}

// addMCP adds the pinned packages of the MCP servers, at the file that
// declares them.
func addMCP(r *inventory.Result, cands map[string]walk.Candidate, ar agents.Result) {
	direct := true
	for _, p := range ar.Packages {
		r.Packages = append(r.Packages, inventory.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Source: mcpSource,
			Location: p.Path, Direct: &direct, Manager: p.Agent, Owner: p.Server})
		if _, ok := cands[p.Path]; !ok && p.Repo != "" {
			cands[p.Path] = walk.Candidate{Path: p.Path, Repo: p.Repo}
		}
	}
}

// mcpSource is the source of an MCP server's package.
const mcpSource = "mcp-server"

// fromLockfile reports whether a source is a file of a project.
func fromLockfile(source string) bool {
	return strings.HasSuffix(source, "lockfile") || source == "go-mod"
}

// add turns an inventory into the input's packages: each lockfile entry
// with its dependency scope, classified one lockfile at a time.
func (in *Input) add(r *inventory.Result, cands map[string]walk.Candidate) {
	in.Rejected = len(r.Rejected)
	in.Errors = append(in.Errors, r.Errors...)
	if in.Counts == nil {
		in.Counts = map[string]int{}
	}

	// One lockfile at a time: its classification is released before the
	// next one, so a large tree never holds them all.
	order := make([]int, len(r.Packages))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return r.Packages[order[a]].Location < r.Packages[order[b]].Location })
	// Reserved at once: growing it by appends would keep two copies of a
	// large inventory at the peak.
	in.Packages = slices.Grow(in.Packages, len(r.Packages))
	var curPath string
	var curScope *depscope.Lockfile
	var curDone bool
	for _, i := range order {
		p := r.Packages[i]
		pk := Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Path: p.Location, Source: p.Source,
			Manager: p.Manager, Tap: p.Tap, Owner: p.Owner, Tool: p.Tool, Title: p.Title, Kind: p.Kind, BuildOnly: p.BuildOnly,
			Installed: p.Installed, Kept: p.Kept}
		if p.Unneeded {
			pk.Unneeded = filepath.Dir(p.Location)
		}
		if c, ok := cands[p.Location]; ok {
			pk.Repo, pk.ModTime, pk.PathIssue = c.Repo, c.ModTime, c.PathIssue
		}
		switch {
		case fromLockfile(p.Source):
			if !curDone || curPath != p.Location {
				var err error
				curPath, curDone = p.Location, true
				if curScope, err = depscope.Classify(p.Location); err != nil {
					in.Errors = append(in.Errors, fmt.Sprintf("dependency scope of %s: %v", p.Location, err))
				}
			}
			l := curScope
			if l != nil {
				pk.Entry, pk.Format = trim(l.Lookup(p.Name, p.Version)), l.Format
			} else {
				pk.Entry = depscope.Entry{Name: p.Name, Version: p.Version, Relation: depscope.Unknown, Scope: depscope.Production}
			}
		default:
			rel := depscope.Unknown
			if p.Direct != nil {
				rel = map[bool]string{true: depscope.Direct, false: depscope.Transitive}[*p.Direct]
			}
			pk.Entry = depscope.Entry{Name: p.Name, Version: p.Version, Relation: rel, Scope: depscope.Production}
		}
		if cs := p.Checked(); p.Source == "runtime" || len(cs) > 1 || cs[0].Ecosystem != p.Ecosystem || cs[0].Name != p.Name {
			// Checked as the packages its advisories name.
			for _, q := range cs {
				rp := pk
				rp.Ecosystem, rp.Name = q.Ecosystem, q.Name
				rp.Entry.Name, rp.Entry.Relation = q.Name, depscope.Direct
				in.Packages = append(in.Packages, rp)
			}
			in.Counts[cs[0].Ecosystem]++
			continue
		}
		in.Packages = append(in.Packages, pk)
		in.Counts[pk.Ecosystem]++
	}
	sortPackages(in.Packages)
	in.intern()
}

// trim keeps of an entry what the fix needs: the first direct dependency
// it hangs from and the ends of its chain. A large tree holds 100,000
// entries, and their full chains would take hundreds of megabytes.
func trim(e depscope.Entry) depscope.Entry {
	if len(e.Via) > 1 {
		e.Via = e.Via[:1]
	}
	if n := len(e.Chain); n > 2 {
		e.Chain = []string{e.Chain[0], e.Chain[n-1]}
	}
	return e
}

// intern makes equal strings share memory after decoding.
func (in *Input) intern() {
	m := map[string]string{}
	f := func(s *string) {
		if v, ok := m[*s]; ok {
			*s = v
		} else {
			m[*s] = *s
		}
	}
	for i := range in.Packages {
		p := &in.Packages[i]
		for _, s := range []*string{&p.Machine, &p.Ecosystem, &p.Path, &p.Source, &p.Manager, &p.Tap, &p.Owner, &p.Tool, &p.Format, &p.Repo, &p.PathIssue, &p.Entry.Relation, &p.Entry.Scope, &p.Name, &p.Version, &p.Entry.Name, &p.Entry.Version, &p.Since} {
			f(s)
		}
		for _, l := range [][]string{p.Entry.Via, p.Entry.Chain, p.Entry.Ranges, p.Entry.Importers, p.Entry.Declared, p.Binaries} {
			for j := range l {
				f(&l[j])
			}
		}
	}
}

// Versions is an inventory reduced to the versions at each place, to tell
// what a scan changed.
type Versions map[VersionKey][]string

// VersionKey is a package at a place; Machine is "" on this Mac.
type VersionKey struct{ Ecosystem, Name, Path, Machine string }

// Versions reduces the input.
func (in *Input) Versions() Versions {
	v := Versions{}
	for _, p := range in.Packages {
		k := VersionKey{p.Ecosystem, p.Name, p.Path, p.Machine}
		if !slices.Contains(v[k], p.Version) {
			v[k] = append(v[k], p.Version)
		}
	}
	for k := range v {
		sort.Strings(v[k])
	}
	return v
}

// Save keeps the input in the cache folder for Evaluate after an update:
// a header line, then one line per package, gzip-compressed, so that
// reading it back never holds the whole document at once.
func Save(cache string, in Input) error {
	b, err := in.encode()
	if err != nil {
		return err
	}
	return saveInput(cache, b)
}

func saveInput(cache string, b []byte) error {
	if err := os.MkdirAll(cache, 0o700); err != nil {
		return err
	}
	return store.WriteAtomic(filepath.Join(cache, InputFile), b)
}

func (in *Input) encode() ([]byte, error) {
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed) // a quarter larger, in half the time
	enc := json.NewEncoder(zw)
	head := *in
	head.Packages, head.Counts = nil, map[string]int{}
	for i := range in.Packages {
		head.Counts[in.Packages[i].Ecosystem]++
	}
	if err := enc.Encode(head); err != nil {
		return nil, err
	}
	for i := range in.Packages {
		if err := enc.Encode(&in.Packages[i]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Load returns the last saved input, or nil when there is none, it is of
// another version or it cannot be read: the next scan writes it again.
func Load(cache string) (*Input, error) {
	return LoadScoped(cache, nil)
}

// LoadHeader returns the last saved input without its packages (Counts
// still says what is installed), or nil like Load.
func LoadHeader(cache string) (*Input, error) {
	var in *Input
	err := read(cache, func(head Input) bool { in = &head; return false }, nil, nil)
	if err != nil || in == nil {
		return nil, err
	}
	in.Packages = []Package{}
	return in, nil
}

// LoadScoped returns the last saved input with only the packages of the
// subjects in scope, or every package when scope is nil; nil like Load.
func LoadScoped(cache string, scope *Scope) (*Input, error) {
	var in *Input
	var want func(eco, name, path, version string) bool
	if scope != nil {
		want = scope.Has
	}
	err := read(cache, func(head Input) bool {
		in = &head
		if scope == nil {
			// Growing it would take twice the memory. The count is only a hint.
			in.Packages = make([]Package, 0, min(max(in.Total(), 0), 1<<20))
		}
		return true
	}, want, func(p Package) { in.Packages = append(in.Packages, p) })
	if err != nil || in == nil {
		return nil, err
	}
	if in.Packages == nil {
		in.Packages = []Package{}
	}
	in.intern()
	in.scope = scope
	return in, nil
}

// Total is the number of packages of the whole input, also when it was
// loaded in part.
func (in *Input) Total() int {
	n := 0
	for _, c := range in.Counts {
		n += c
	}
	return n
}

// LoadVersions reads only the versions of the last saved input.
func LoadVersions(cache string) (Versions, error) {
	var v Versions
	err := read(cache, func(Input) bool { v = Versions{}; return true }, nil, func(p Package) {
		k := VersionKey{p.Ecosystem, p.Name, p.Path, p.Machine}
		if !slices.Contains(v[k], p.Version) {
			v[k] = append(v[k], p.Version)
		}
	})
	for k := range v {
		sort.Strings(v[k])
	}
	return v, err
}

// read decodes the saved input: head gets the header and says whether to
// go on with the packages, which pkg gets one at a time; with want, only
// those it wants.
func read(cache string, head func(Input) bool, want func(eco, name, path, version string) bool, pkg func(Package)) error {
	f, err := os.Open(filepath.Join(cache, InputFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil
	}
	// One JSON document per line (Save). The line buffer is reused, and a
	// package out of scope is never decoded in full: an update reads every
	// line but keeps few of them.
	sc := bufio.NewScanner(io.LimitReader(zr, 1<<30))
	sc.Buffer(make([]byte, 0, 64<<10), 64<<20)
	if !sc.Scan() {
		return nil
	}
	var h Input
	if err := json.Unmarshal(sc.Bytes(), &h); err != nil || h.Version != inputVersion {
		return nil
	}
	if h.Counts == nil {
		h.Counts = map[string]int{}
	}
	if !head(h) {
		return nil
	}
	for sc.Scan() {
		if want != nil {
			var k struct{ Ecosystem, Name, Path, Version string }
			if err := json.Unmarshal(sc.Bytes(), &k); err != nil {
				return nil
			}
			if !want(k.Ecosystem, k.Name, k.Path, k.Version) {
				continue
			}
		}
		var p Package
		if err := json.Unmarshal(sc.Bytes(), &p); err != nil {
			return nil
		}
		pkg(p)
	}
	return nil
}

// Ecosystems returns the advisory ecosystems present in the input, so an
// update downloads only those.
func (in *Input) Ecosystems() []string {
	var out []string
	for eco, n := range in.Counts {
		if n == 0 {
			continue
		}
		for _, e := range append([]string{eco}, advisories.CompanionsOf(eco)...) {
			if advisories.IsKnown(e) && !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
	}
	for _, eco := range in.PastEcosystems {
		for _, e := range append([]string{eco}, advisories.CompanionsOf(eco)...) {
			if advisories.IsKnown(e) && !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
	}
	out = append(out, advisories.Releases)
	sort.Strings(out)
	return out
}

// Options of Evaluate.
type Options struct {
	EngineVersion string
	Run           string
	Now           time.Time
	// Changed are the advisory IDs the last update brought, per ecosystem.
	Changed map[string][]string
	// Full is true for a scan, false for a match after an update: only a
	// scan logs the inventory and counts as last_scan_at.
	Full bool
	// Previous are the versions of the scan before, for the log's
	// inventory changes; nil on the first scan. PreviousFrom is instead
	// the cache folder to read them from (LoadVersions) once the match is
	// done, so they are not held during it.
	Previous     Versions
	PreviousFrom string
	// Read are the servers read for a match that is not Full (Recheck).
	Read map[string]bool
	// remembered: the caller has already brought the history up to date
	// with the whole inventory (Recheck).
	remembered bool
	// changes are what a read of some paths changed in the inventory (Paths).
	changes *contract.ScanChanges
	// wanted go to the state's advisories_wanted (Paths).
	wanted []string
}

// Report is what Evaluate wrote.
type Report struct {
	Findings *contract.Findings
	Changes  []decisions.Change
	Errors   []string
}

// advisoryStatus is the advisories block of findings.json, from state.json.
func advisoryStatus(state contract.State) contract.AdvisoryStatus {
	adv := contract.AdvisoryStatus{Sources: []contract.SourceStatus{}}
	if state.LastUpdateAt != nil {
		adv.UpdatedAt = *state.LastUpdateAt
	}
	for _, w := range state.AdvisoryWatermarks {
		adv.Sources = append(adv.Sources, contract.SourceStatus{Name: w.Name, NewestModified: w.NewestModified, Records: w.Records})
	}
	return adv
}

// RefreshAdvisories copies the advisory status of state.json into
// findings.json, for an update that brought nothing to match: without it
// the findings would look stale until the next scan. It takes the lock and
// does nothing before the first scan.
func RefreshAdvisories(st *store.Store) error {
	if err := st.Lock(); err != nil {
		return err
	}
	defer st.Unlock()
	f, err := findings.Read(st)
	if err != nil || f == nil {
		return err
	}
	var state contract.State
	if err := st.ReadJSON(store.StateFile, contract.KindState, &state); err != nil {
		return err
	}
	f.Advisories = advisoryStatus(state)
	return findings.Write(st, f)
}

// assessed is what the match of an input gives before the life cycle,
// the decisions and the files: the part the canary also runs.
type assessed struct {
	mac      []inventory.Check
	res      match.Result
	kev      map[string]advisories.KEVEntry
	notVerif []contract.NotVerifiable
	sites    []contract.Site
	cur      []contract.Finding
	// ownUnknown: HeedGuard's list of releases is not downloaded.
	ownUnknown bool
}

// assess matches an input and builds its findings: match, fix plans,
// sites and the assembled findings with their levels. own is the version of
// HeedGuard to check, empty for none.
func assess(db *advisories.DB, in *Input, stored []contract.Identity, changed map[string][]string, now time.Time, appVersions bool, own string, recentDays int, testData []string, baseline *time.Time) (*assessed, error) {
	// Match.
	mp := make([]match.Package, 0, len(in.Packages)+len(in.past))
	for i := range in.Packages {
		p := &in.Packages[i]
		mp = append(mp, match.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Location: p.Path, Relation: p.Entry.Relation, Scope: p.Entry.Scope, Machine: p.Machine})
	}
	for i := range in.past {
		p := &in.past[i]
		mp = append(mp, match.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Location: p.Path, Past: true})
	}
	kev, kevErr := db.KEV()
	if kevErr != nil && !errors.Is(kevErr, advisories.ErrNotDownloaded) {
		return nil, kevErr
	}
	res := match.Run(db, match.Input{Packages: mp, Stored: stored, Changed: changed, KEV: kev, Now: now})
	mp = nil
	// The packages of the matched subjects, by place, for their fixes.
	matched := map[subject]bool{}
	for _, m := range res.Matches {
		matched[subject{m.Ecosystem, m.Package}] = true
	}
	byLoc := map[locKey]*Package{}
	for _, ps := range [][]Package{in.past, in.Packages} {
		for i := range ps {
			p := &ps[i]
			if matched[subject{p.Ecosystem, advisories.Normalize(p.Ecosystem, p.Name)}] {
				byLoc[keyOf(p.Machine, p.Path, p.Ecosystem, p.Name, p.Version)] = p
			}
		}
	}
	notVerif := slices.Clone(in.NotVerif)
	if errors.Is(kevErr, advisories.ErrNotDownloaded) {
		notVerif = append(notVerif, detailed(contract.NotVerifiable{Machine: in.Machine, Check: "kev", Reason: "not_downloaded"}, "run_update"))
	}
	// From the counts, not from what was matched: a scoped input holds
	// only some of the packages.
	onServers := map[string]bool{}
	for _, s := range in.Servers {
		if s.Ecosystem == "" {
			continue
		}
		onServers[s.Ecosystem] = true
		check := "advisories:" + s.Ecosystem
		switch _, err := db.Lookup(s.Ecosystem, ""); {
		case !advisories.IsKnown(s.Ecosystem):
			notVerif = append(notVerif, detailed(contract.NotVerifiable{Machine: s.ID, Check: check, Reason: "no_source"}, "count_packages_of", strconv.Itoa(s.Packages), s.Distro))
		case errors.Is(err, advisories.ErrNotDownloaded):
			notVerif = append(notVerif, detailed(contract.NotVerifiable{Machine: s.ID, Check: check, Reason: "not_downloaded"}, "run_update"))
		default:
			// The release that fills its gaps.
			for _, e := range advisories.CompanionsOf(s.Ecosystem) {
				if _, err := db.Lookup(e, ""); errors.Is(err, advisories.ErrNotDownloaded) {
					notVerif = append(notVerif, detailed(contract.NotVerifiable{Machine: s.ID, Check: "advisories:" + e, Reason: "not_downloaded"}, "run_update"))
				}
			}
		}
		// Posture rules that could not be verified.
		notVerif = append(notVerif, unknownRules(s.ID, s.Posture)...)
		// Exposure: listeners no package could be tied to, or none
		// read at all.
		switch {
		case s.ExposureUnread:
			notVerif = append(notVerif, contract.NotVerifiable{Machine: s.ID, Check: "exposure", Reason: "unreadable"})
		case len(s.Unattributed) > 0:
			notVerif = append(notVerif, contract.NotVerifiable{Machine: s.ID, Check: "exposure:ports", Reason: "not_attributable", Detail: strings.Join(s.Unattributed, ", ")})
		}
	}
	for _, eco := range slices.Sorted(maps.Keys(in.Counts)) {
		n := in.Counts[eco]
		if n == 0 || onServers[eco] {
			continue
		}
		if !advisories.IsKnown(eco) {
			notVerif = append(notVerif, detailed(contract.NotVerifiable{Machine: in.Machine, Check: "advisories:" + eco, Reason: "no_source"}, "count_packages", strconv.Itoa(n)))
			continue
		}
		for _, e := range append([]string{eco}, advisories.CompanionsOf(eco)...) {
			if _, err := db.Lookup(e, ""); errors.Is(err, advisories.ErrNotDownloaded) {
				notVerif = append(notVerif, detailed(contract.NotVerifiable{Machine: in.Machine, Check: "advisories:" + e, Reason: "not_downloaded"}, "run_update"))
			}
		}
		if eco == advisories.VSCode {
			// Only malicious and removed extensions have a source.
			notVerif = append(notVerif, detailed(contract.NotVerifiable{Machine: in.Machine, Check: "extensions:vulnerabilities", Reason: "no_source"}, "count_extensions", strconv.Itoa(n)))
		}
	}
	sort.Slice(notVerif, func(i, j int) bool { return notVerif[i].Check < notVerif[j].Check })

	// Fixes and sites.
	knownOf := map[[2]string]*match.Known{}
	known := func(eco, name string) *match.Known {
		k, ok := knownOf[[2]string{eco, name}]
		if !ok && fix.NamesVersion(eco) {
			if recs, err := db.Lookup(eco, name); err == nil {
				k = match.NewKnown(recs, eco, name)
			}
			knownOf[[2]string{eco, name}] = k
		}
		return k
	}
	var items []fix.Item
	type ref struct{ match, loc int }
	var refs []ref
	exposed := map[ref]bool{}
	seen := map[ref][2]string{} // of what is gone: from, until
	install := map[ref]string{} // of the malicious ones
	tests := map[ref]findings.TestData{}
	// By file: it looks at the disk, and a lockfile has many findings.
	testFiles := map[[2]string]findings.TestData{}
	idle := idleRepos(in.Repos, now)
	for mi, m := range res.Matches {
		strict := m.Malicious || level.KEV(m.Records, kev) != nil
		for li, l := range m.Locations {
			loc := fix.Location{Ecosystem: m.Ecosystem, Name: m.Package, Version: l.Version, Path: l.Path, Machine: l.Machine,
				Entry: depscope.Entry{Name: m.Package, Version: l.Version, Relation: l.Relation, Scope: l.Scope}}
			it := fix.Item{Finding: m.ID}
			if p := byLoc[keyOf(l.Machine, l.Path, m.Ecosystem, m.Package, l.Version)]; p != nil {
				// macOS is exposed while a Sharing service is on.
				loc.Binaries, exposed[ref{mi, li}] = p.Binaries, p.Exposed || p.Ecosystem == "macOS" && len(in.MacSharing) > 0
				loc.Name, loc.Source, loc.Manager, loc.Tap, loc.Format, loc.Entry, loc.PathIssue = p.Name, p.Source, p.Manager, p.Tap, p.Format, p.Entry, p.PathIssue
				loc.Owner, loc.Tool, loc.PinnedBy = p.Owner, p.Tool, p.PinnedBy
				loc.Default, loc.Installed, loc.Kept = p.Default, p.Installed, p.Kept
				file := [2]string{p.Machine, p.Path}
				if _, ok := testFiles[file]; !ok {
					testFiles[file] = testDataOf(p, testData)
				}
				tests[ref{mi, li}] = testFiles[file]
				it.TestData = testFiles[file].Counts(strict)
				it.Repo, it.ModTime = p.Repo, p.ModTime
				if m.Malicious {
					install[ref{mi, li}] = installOf(p)
				}
				if p.Until != "" {
					seen[ref{mi, li}] = [2]string{p.Since, p.Until}
				}
			}
			it.Loc = loc
			if s, past := seen[ref{mi, li}]; past {
				it.Plan = fix.Past(s[0], s[1])
			} else {
				it.Plan = fix.ForKnown(m.Records, known(m.Ecosystem, m.Package), loc)
				if p := byLoc[keyOf(l.Machine, l.Path, m.Ecosystem, m.Package, l.Version)]; p != nil && !m.Malicious && !it.TestData {
					it.Plan.Unneeded = unneeded(p, idle, it.Plan.Command)
				}
			}
			items = append(items, it)
			refs = append(refs, ref{mi, li})
		}
	}
	// Posture: a site per file, the repo's for a repo's file; a server's
	// file is a site of that server.
	postureAt := len(items)
	for _, p := range in.Posture {
		it := fix.Item{Loc: fix.Location{Path: p.Path, Name: p.Agent}, Repo: p.Repo}
		if p.Repo == "" {
			it.Loc.Source = "agent-config"
		}
		items = append(items, it)
	}
	mac := macChecks(db, in)
	notVerif = append(notVerif, unknownRules(in.Machine, mac)...)
	failed := in.serverFailures(mac)
	for _, p := range failed {
		src := "server-config"
		if p.mac {
			src = "mac-config"
		}
		items = append(items, fix.Item{Loc: fix.Location{Machine: p.machine, Path: p.path, Source: src}})
	}
	// Outdated casks and apps: a site each, the cask's command.
	outdatedAt := len(items)
	var outItems []outdated.Item
	if appVersions {
		var err error
		if outItems, err = findOutdated(db, in); err != nil {
			return nil, err
		}
	}
	for _, o := range outItems {
		it := fix.Item{Loc: fix.Location{Path: o.Path, Name: o.Name, Source: "macos-app"}}
		if o.Kind == outdated.Cask {
			it.Loc.Source, it.Plan = "homebrew-cask", fix.UpgradeCask(o.Token)
		} else {
			why := reason.New("update_app", o.Name, o.Latest)
			it.Plan = fix.Plan{Kind: fix.Unknown, Unavailable: why.Text, Reason: why.Reason}
		}
		items = append(items, it)
	}
	// Runtimes in a line without support: their install's site.
	eolAt := len(items)
	eolItems, err := findEOL(db, in, now)
	if err != nil {
		return nil, err
	}
	for _, e := range eolItems {
		items = append(items, eolFixItem(e))
	}
	// HeedGuard itself.
	ownAt := len(items)
	var self *ownItem
	ownUnknown := false
	if own != "" {
		switch self, err = findOwn(db, in, own); {
		case notDownloaded(err):
			ownUnknown = true
			notVerif = append(notVerif, detailed(contract.NotVerifiable{Machine: in.Machine, Check: ownCheck, Reason: "not_downloaded"}, "run_update"))
		case err != nil:
			return nil, err
		case self != nil:
			items = append(items, self.fixItem())
		}
	}
	// Releases too new to trust.
	recentAt := len(items)
	recent := findRecent(in, &res, testData, recentDays, now)
	scripts := withScript(recent)
	for _, p := range recent {
		items = append(items, recentFixItem(p, recentDays, scripts[release{p.Ecosystem, p.Name, p.Version}]))
	}
	sites, siteIDs := fix.Sites(items, in.Repos, in.Machine, now)
	located := make([][]findings.Located, len(res.Matches))
	for i, r := range refs {
		machine := in.Machine
		if l := res.Matches[r.match].Locations[r.loc]; l.Machine != "" {
			machine = l.Machine
		}
		located[r.match] = append(located[r.match], findings.Located{Machine: machine, Site: siteIDs[i], Location: res.Matches[r.match].Locations[r.loc], Plan: items[i].Plan, Exposed: exposed[r], TestData: tests[r],
			SeenFrom: seen[r][0], SeenUntil: seen[r][1], Install: install[r]})
	}

	// Findings.
	minted := map[string]time.Time{}
	for _, id := range res.Identities {
		minted[id.ID] = id.MintedAt
	}
	cur := make([]contract.Finding, 0, len(res.Matches))
	for i, m := range res.Matches {
		cur = append(cur, findings.Assemble(m, located[i], kev, minted[m.ID], baseline))
	}
	cur = append(cur, posture(&res, in, failed, siteIDs[postureAt:postureAt+len(in.Posture)+len(failed)], now, baseline)...)
	cur = append(cur, outdatedFindings(&res, in, outItems, siteIDs[outdatedAt:eolAt], now, baseline)...)
	cur = append(cur, eolFindings(&res, in, eolItems, siteIDs[eolAt:ownAt], now, baseline)...)
	if self != nil {
		cur = append(cur, ownFinding(&res, in, self, siteIDs[ownAt], now, baseline)...)
	}
	cur = append(cur, recentFindings(&res, in, recent, scripts, siteIDs[recentAt:], recentDays, now, baseline)...)
	return &assessed{mac: mac, res: res, kev: kev, notVerif: notVerif, sites: sites, cur: cur, ownUnknown: ownUnknown}, nil
}

// Evaluate matches an input against the advisories and writes every file.
// It takes the store's lock.
func Evaluate(st *store.Store, db *advisories.DB, in *Input, o Options) (*Report, error) {
	if err := st.Lock(); err != nil {
		return nil, err
	}
	defer st.Unlock()
	return evaluate(st, db, in, o)
}

// evaluate is Evaluate with the lock already taken.
func evaluate(st *store.Store, db *advisories.DB, in *Input, o Options) (*Report, error) {
	now := o.Now.UTC()
	today := o.Now.Local().Format("2006-01-02")
	if db.Now.IsZero() {
		db.Now = now
	}
	// The canary first: a run that cannot find it changes no file.
	if err := canary(st.Paths.Cache, db, now); err != nil {
		line := contract.Activity{Header: contract.Header{Kind: contract.KindActivity, SchemaVersion: contract.Versions[contract.KindActivity]},
			At: now, Run: o.Run, Type: "error", Source: "canary", Message: err.Error()}
		if lerr := st.AppendActivity(today, line); lerr != nil {
			return nil, errors.Join(err, lerr)
		}
		return nil, err
	}
	for _, f := range []struct{ name, kind string }{{store.StateFile, contract.KindState}, {store.FindingsFile, contract.KindFindings}, {store.DecisionsFile, contract.KindDecisions}, {store.ConfigFile, contract.KindConfig}} {
		if _, err := st.Migrate(f.name, f.kind); err != nil {
			return nil, err
		}
	}
	var state contract.State
	switch err := st.ReadJSON(store.StateFile, contract.KindState, &state); {
	case errors.Is(err, os.ErrNotExist):
		state.Header = contract.Header{Kind: contract.KindState, SchemaVersion: contract.Versions[contract.KindState]}
		state.Identities, state.AdvisoryWatermarks = []contract.Identity{}, []contract.Watermark{}
	case err != nil:
		return nil, err
	}
	prev, err := findings.Read(st)
	if err != nil {
		return nil, err
	}
	cfg, err := config.Load(st)
	if err != nil {
		return nil, err
	}
	// A server removed since the inventory was read, or by an engine that
	// left its findings behind.
	watched := map[string]bool{in.Machine: true}
	for _, s := range cfg.Servers {
		watched[s.Alias] = true
	}
	in = in.only(watched)
	if prev != nil {
		findings.KeepMachines(prev, watched, now)
	}
	switch {
	case o.Full:
		err = in.remember(st, prev, nil, in.StartedAt, now)
	case !o.remembered:
		err = in.recall(st)
	}
	if err != nil {
		return nil, err
	}
	decs, err := decisions.Load(st)
	if err != nil {
		return nil, err
	}
	rep := &Report{}

	// Outdated casks and apps only while the check is on; turning it off
	// forgets their findings instead of resolving them.
	appVersions := cfg.Checks.AppVersions
	if !appVersions && prev != nil {
		prev.Findings = slices.DeleteFunc(prev.Findings, func(f contract.Finding) bool { return f.Kind == "outdated" && f.Check != ownCheck })
	}
	own := ""
	if checksOwn(cfg, o.EngineVersion) {
		own = o.EngineVersion
	} else if prev != nil {
		prev.Findings = slices.DeleteFunc(prev.Findings, func(f contract.Finding) bool { return f.Check == ownCheck })
	}
	in.dateFromLists(st.Paths.Cache, cfg.Checks.RecentDays, now)
	a, err := assess(db, in, state.Identities, o.Changed, now, appVersions, own, cfg.Checks.RecentDays, cfg.TestData, func(full bool) *time.Time {
		if state.BaselineAt == nil && full {
			b := now
			state.BaselineAt = &b
		}
		return state.BaselineAt
	}(o.Full))
	if err != nil {
		return nil, err
	}
	res, notVerif, sites, cur := a.res, a.notVerif, a.sites, a.cur
	rep.Errors = append(rep.Errors, res.Errors...)
	var rejected []contract.Activity
	state.RejectedAdvisories, rejected = rejectOnce(state.RejectedAdvisories, res.Rejected)
	inst := installedFor(prev, in)
	ownInstalled(inst, prev, own)
	scanned := map[string]bool{in.Machine: in.Status == "ok"}
	for _, s := range in.Servers {
		scanned[s.ID] = s.Status == "ok"
	}
	// A posture rule that could not be verified proves nothing.
	unverified := map[string]bool{in.Machine + "\x00" + ownCheck: a.ownUnknown}
	for _, c := range a.mac {
		if c.State == inventory.Unknown {
			unverified[in.Machine+"\x00"+c.Rule] = true
		}
	}
	for _, s := range in.Servers {
		for _, c := range s.Posture {
			if c.State == inventory.Unknown {
				unverified[s.ID+"\x00"+c.Rule] = true
			}
		}
	}
	home, _ := os.UserHomeDir()
	UseShellHistory(cur, cfg.Checks.ShellHistory, home, now)
	forgetRecent(prev, cur)
	out := findings.Advance(findings.Lifecycle{Previous: prev, Current: cur, Installed: inst, Past: in.pastInstalled(),
		Scanned: scanned, Unverified: unverified, Unread: in.unread, Events: res.Events, Withdrawn: res.Withdrawn, Now: now})

	// Decisions.
	newDecs, changes := decisions.Apply(decs.Decisions, out.Findings, sites, res.Identities, res.Events, now, today)
	decs.Decisions = newDecs
	rep.Changes = changes
	sum, err := decisions.Save(st, decs, now)
	if err != nil {
		return nil, err
	}

	// findings.json.
	scan := contract.Scan{StartedAt: in.StartedAt.UTC(), FinishedAt: now, Machines: []contract.MachineScanned{{
		ID: in.Machine, Name: in.Name, Kind: "mac", ScannedAt: in.ReadAt.UTC(), Packages: in.macPackages(), Status: in.Status, Error: in.Error}}}
	// A server not read keeps the time of its last full read, so that its
	// data shows as out of date.
	lastRead := map[string]contract.MachineScanned{}
	if prev != nil {
		for _, m := range prev.Scan.Machines {
			lastRead[m.ID] = m
		}
	}
	for _, s := range in.Servers {
		at, distro := s.ScannedAt, s.Distro
		if m, ok := lastRead[s.ID]; ok && s.Status != "ok" {
			at, distro = m.ScannedAt, m.Distro
		}
		scan.Machines = append(scan.Machines, contract.MachineScanned{ID: s.ID, Name: s.ID, Kind: "server", ScannedAt: at,
			Packages: s.Packages, Status: s.Status, Error: s.Error, ErrorCode: s.ErrorCode, Distro: distro})
	}
	if !o.Full && prev != nil {
		// A match after an update reads no machine; a check, only its
		// servers.
		read := scan.Machines
		scan = prev.Scan
		scan.Machines = slices.Clone(scan.Machines)
		for i, m := range scan.Machines {
			if j := slices.IndexFunc(read, func(x contract.MachineScanned) bool { return x.ID == m.ID }); o.Read[m.ID] && j >= 0 {
				scan.Machines[i] = read[j]
			}
		}
	}
	doc := findings.Build(findings.Document{EngineVersion: o.EngineVersion, Scan: scan, Advisories: advisoryStatus(state), BaselineAt: state.BaselineAt,
		Packages: in.PackagesRead(), Sites: sites, NotVerifiable: notVerif}, out.Findings, now)
	if err := findings.Write(st, doc); err != nil {
		return nil, err
	}
	rep.Findings = doc

	// state.json.
	state.Identities, state.DecisionsSHA256 = pruneRecent(res.Identities, out.Findings), sum
	if o.Full {
		state.LastScanAt = &now
	}
	for _, eco := range o.wanted {
		if !slices.Contains(state.AdvisoriesWanted, eco) {
			state.AdvisoriesWanted = append(state.AdvisoriesWanted, eco)
		}
	}
	if err := st.WriteJSON(store.StateFile, state); err != nil {
		return nil, err
	}

	// Activity log.
	var lines []contract.Activity
	if o.Full {
		old := o.Previous
		if old == nil && o.PreviousFrom != "" {
			if old, err = LoadVersions(o.PreviousFrom); err != nil {
				return nil, err
			}
		}
		machines := []contract.ScanMachine{{ID: in.Machine, Packages: in.macPackages(), Status: in.Status, Error: in.Error}}
		for _, s := range in.Servers {
			machines = append(machines, contract.ScanMachine{ID: s.ID, Packages: s.Packages, Status: s.Status, Error: s.Error})
		}
		lines = append(lines, contract.Activity{Type: "scan", DurationMS: now.Sub(in.StartedAt.UTC()).Milliseconds(),
			Machines: machines, Changes: changesSince(old, in)})
	}
	if c := o.changes; c != nil && c.Installed.Count+c.Updated.Count+c.Removed.Count > 0 {
		lines = append(lines, contract.Activity{Type: "reread", Changes: c})
	}
	if len(o.Changed) > 0 {
		l := res.Log
		l.Muted = mutedAmong(doc.Findings, o.Changed)
		l.Affecting -= l.Muted
		if l.Affecting < 0 {
			l.Affecting = 0
		}
		lines = append(lines, l)
	}
	lines = append(lines, res.Activities()...)
	lines = append(lines, out.Log...)
	for _, c := range changes {
		d := c.Decision
		lines = append(lines, contract.Activity{Type: "decision", Decision: &d, Change: c.Change})
	}
	for _, e := range rep.Errors {
		lines = append(lines, contract.Activity{Type: "error", Source: "match", Message: e})
	}
	lines = append(lines, rejected...)
	if o.Full {
		for _, e := range in.Errors {
			lines = append(lines, contract.Activity{Type: "error", Source: "inventory", Message: e})
		}
	}
	for _, l := range lines {
		l.Header = contract.Header{Kind: contract.KindActivity, SchemaVersion: contract.Versions[contract.KindActivity]}
		l.At, l.Run = now, o.Run
		if err := st.AppendActivity(today, l); err != nil {
			return nil, err
		}
	}
	return rep, nil
}

// MaxRejected bounds the rejected advisories kept in state.json.
const MaxRejected = 1000

// rejectOnce adds this match's rejected advisories to those already known
// and returns an error line for each new one: a record with ranges that
// cannot be compared is said once per version of it, not at every scan.
func rejectOnce(known []contract.RejectedAdvisory, now []match.Rejected) ([]contract.RejectedAdvisory, []contract.Activity) {
	seen := map[contract.RejectedAdvisory]bool{}
	for _, k := range known {
		seen[contract.RejectedAdvisory{ID: k.ID, Modified: k.Modified.UTC()}] = true
	}
	var lines []contract.Activity
	for _, r := range now {
		k := contract.RejectedAdvisory{ID: r.ID, Modified: r.Modified.UTC()}
		if seen[k] {
			continue
		}
		seen[k] = true
		known = append(known, k)
		lines = append(lines, contract.Activity{Type: "error", Source: "advisory", Check: r.ID,
			Message: r.ID + ": left out, its ranges cannot be compared: " + r.Reason})
	}
	if len(known) > MaxRejected {
		known = known[len(known)-MaxRejected:]
	}
	return known, lines
}

type subject struct{ eco, key string }

type locKey struct{ machine, path, eco, key, version string }

func keyOf(machine, path, eco, name, version string) locKey {
	return locKey{machine, path, eco, advisories.Normalize(eco, name), version}
}

// installedFor indexes the versions the life cycle asks about: those of the
// packages at the locations of the previous findings, the only ones whose
// disappearance it must explain.
func installedFor(prev *contract.Findings, in *Input) *findings.Installed {
	inst := findings.NewInstalled()
	if prev == nil {
		return inst
	}
	asked := map[locKey]bool{}
	for _, f := range prev.Findings {
		for _, l := range f.Locations {
			asked[keyOf(l.Machine, l.Path, f.Ecosystem, f.Package, "")] = true
		}
	}
	for i := range in.Packages {
		p := &in.Packages[i]
		m := in.machineOf(p)
		if asked[keyOf(m, p.Path, p.Ecosystem, p.Name, "")] {
			inst.Add(m, p.Path, p.Ecosystem, p.Name, p.Version)
		}
	}
	return inst
}

// mutedAmong counts the findings muted or accepted that hold an advisory
// the last update brought.
func mutedAmong(fs []contract.Finding, changed map[string][]string) int {
	n := 0
	for _, f := range fs {
		if f.State != "muted" && f.State != "accepted" {
			continue
		}
		for _, a := range f.Advisories {
			if slices.Contains(changed[f.Ecosystem], a.ID) {
				n++
				break
			}
		}
	}
	return n
}

// changesSince compares the inventory with the previous scan's, per package
// and place: installed, updated (another set of versions) or removed.
func changesSince(old Versions, in *Input) *contract.ScanChanges {
	if old == nil {
		return nil
	}
	cur := in.Versions()
	sorted := func(v Versions) []VersionKey {
		ks := make([]VersionKey, 0, len(v))
		for k := range v {
			ks = append(ks, k)
		}
		sort.Slice(ks, func(i, j int) bool {
			a, b := ks[i], ks[j]
			if a.Ecosystem != b.Ecosystem {
				return a.Ecosystem < b.Ecosystem
			}
			if a.Name != b.Name {
				return a.Name < b.Name
			}
			return a.Path < b.Path
		})
		return ks
	}
	c := &contract.ScanChanges{}
	add := func(l *contract.ChangeList, s string) {
		l.Count++
		if len(l.First) < 50 {
			l.First = append(l.First, s)
		}
	}
	for _, k := range sorted(cur) {
		v := strings.Join(cur[k], ", ")
		switch ov, ok := old[k]; {
		case !ok:
			add(&c.Installed, fmt.Sprintf("%s %s %s", k.Ecosystem, k.Name, v))
		case !slices.Equal(ov, cur[k]):
			add(&c.Updated, fmt.Sprintf("%s %s %s → %s", k.Ecosystem, k.Name, strings.Join(ov, ", "), v))
		}
	}
	for _, k := range sorted(old) {
		if _, ok := cur[k]; !ok {
			add(&c.Removed, fmt.Sprintf("%s %s %s", k.Ecosystem, k.Name, strings.Join(old[k], ", ")))
		}
	}
	return c
}

// gradle counts the Gradle builds the walk found. Without a lockfile the
// resolved versions are not written anywhere, and resolving them would
// mean running Gradle; with gradle.lockfile they could be read, but the
// Maven ecosystem is not supported yet. Either way they are not
// verified, and say so.
func gradle(cands []walk.Candidate) []contract.NotVerifiable {
	builds, locked := map[string]bool{}, map[string]bool{}
	for _, c := range cands {
		if c.Ecosystem != "Maven" {
			continue
		}
		dir := filepath.Dir(c.Path)
		if c.Kind == "lockfile" {
			locked[dir] = true
		} else {
			builds[dir] = true
		}
	}
	var noLock, unsupported int
	for d := range builds {
		if locked[d] {
			unsupported++
		} else {
			noLock++
		}
	}
	var out []contract.NotVerifiable
	if noLock > 0 {
		out = append(out, gradleBuilds("no_lockfile", noLock))
	}
	if unsupported > 0 {
		out = append(out, gradleBuilds("unsupported", unsupported))
	}
	return out
}

func gradleBuilds(why string, n int) contract.NotVerifiable {
	nv := contract.NotVerifiable{Machine: Local, Check: "lockfile:gradle", Reason: why}
	if n == 1 {
		return detailed(nv, "count_build")
	}
	return detailed(nv, "count_builds", strconv.Itoa(n))
}

// denoLocks counts the deno.lock files, which can hold npm packages and are
// not read yet.
func denoLocks(cands []walk.Candidate) int {
	n := 0
	for _, c := range cands {
		if c.Ecosystem == "Deno" {
			n++
		}
	}
	return n
}

// fileCount is a not verifiable check that says how many files it is about.
func fileCount(check, why string, n int) contract.NotVerifiable {
	nv := contract.NotVerifiable{Machine: Local, Check: check, Reason: why}
	if n == 1 {
		return detailed(nv, "count_file")
	}
	return detailed(nv, "count_files", strconv.Itoa(n))
}

// detailed is nv with a detail the app can say in its language.
func detailed(nv contract.NotVerifiable, code string, args ...string) contract.NotVerifiable {
	r := reason.New(code, args...)
	nv.Detail, nv.DetailReasons = r.Text, contract.Reasons(r.Reason)
	return nv
}

// postureItem is one failed rule at one place.
type postureItem struct {
	machine, rule, path, fix string
	mac                      bool
	why                      []contract.Reason
}

// unknownRules are the posture rules a machine could not verify.
func unknownRules(machine string, cs []inventory.Check) []contract.NotVerifiable {
	var out []contract.NotVerifiable
	for _, c := range cs {
		if c.State == inventory.Unknown {
			kind := "unsupported"
			if strings.Contains(c.Detail, "root") {
				kind = "requires_root"
			}
			out = append(out, contract.NotVerifiable{Machine: machine, Check: "posture:" + c.Rule, Reason: kind, Detail: c.Detail, DetailReasons: c.DetailReasons})
		}
	}
	return out
}

// macChecks are this Mac's posture rules, C6 included, or none when they
// were not read.
func macChecks(db *advisories.DB, in *Input) []inventory.Check {
	if in.Mac == nil {
		return nil
	}
	version := ""
	for _, p := range in.Packages {
		if p.Ecosystem == "macOS" && (p.Machine == "" || p.Machine == in.Machine) {
			version = p.Version
		}
	}
	var majors []int
	if recs, err := db.Lookup(advisories.MacOS, advisories.MacOS); err == nil {
		for _, r := range recs {
			v, _ := strings.CutPrefix(r.ID, "SOFA-"+advisories.MacOS+"-")
			if m, err := strconv.Atoi(strings.SplitN(v, ".", 2)[0]); err == nil {
				majors = append(majors, m)
			}
		}
	}
	out := slices.Clone(in.Mac)
	out = append(out, macos.SupportedCheck(version, majors))
	slices.SortFunc(out, func(a, b inventory.Check) int { return strings.Compare(a.Rule, b.Rule) })
	return out
}

// serverFailures are the failed posture rules of this Mac and of the
// servers read in full, in order.
func (in *Input) serverFailures(mac []inventory.Check) []postureItem {
	var out []postureItem
	for _, c := range mac {
		if c.State == inventory.Fail {
			text := c.Fix
			if c.Detail != "" {
				text += " (" + c.Detail + ")"
			}
			out = append(out, postureItem{in.Machine, c.Rule, c.Path, text, true, c.Reasons()})
		}
	}
	for _, s := range in.Servers {
		if s.Status != "ok" {
			continue
		}
		for _, c := range s.Posture {
			if c.State != inventory.Fail {
				continue
			}
			text := c.Fix
			if c.Detail != "" {
				text += " (" + c.Detail + ")"
			}
			out = append(out, postureItem{s.ID, c.Rule, c.Path, text, false, c.Reasons()})
		}
	}
	return out
}

// posture turns the failed rules into one finding per rule and machine,
// with a location per file, at the level of posture, identified like
// advisories'. siteIDs are the sites of in.Posture and then of
// servers, in order.
func posture(res *match.Result, in *Input, servers []postureItem, siteIDs []string, now time.Time, baseline *time.Time) []contract.Finding {
	var all []postureItem
	for _, p := range in.Posture {
		all = append(all, postureItem{in.Machine, p.Rule, p.Path, p.Fix, false, contract.Reasons(p.Reason)})
	}
	all = append(all, servers...)
	type key struct{ machine, rule string }
	byRule := map[key][]int{}
	for i, p := range all {
		k := key{p.machine, p.rule}
		byRule[k] = append(byRule[k], i)
	}
	if len(byRule) == 0 {
		return nil
	}
	keys := slices.SortedFunc(maps.Keys(byRule), func(a, b key) int {
		if a.machine != b.machine {
			return strings.Compare(a.machine, b.machine)
		}
		return strings.Compare(a.rule, b.rule)
	})
	var obs []identity.Observation
	for _, k := range keys {
		obs = append(obs, identity.Observation{Subject: identity.Subject{Check: k.rule, Machine: k.machine}, Advisories: []identity.Advisory{{ID: k.rule}}})
	}
	ids := identity.Assign(res.Identities, obs, now)
	res.Identities, res.Events = ids.Identities, append(res.Events, ids.Events...)
	minted := map[string]time.Time{}
	for _, id := range ids.Identities {
		minted[id.ID] = id.MintedAt
	}
	a := level.Posture()
	var out []contract.Finding
	for _, as := range ids.Findings {
		f := contract.Finding{ID: as.ID, Kind: "posture", Check: as.Subject.Check, Machine: as.Subject.Machine,
			Aliases: []string{}, State: findings.Open, Level: a.Level, LevelReasons: slices.Clone(a.Reasons)}
		for _, i := range byRule[key{f.Machine, f.Check}] {
			p := all[i]
			f.Locations = append(f.Locations, contract.Location{Machine: p.machine, Site: siteIDs[i], Path: p.path,
				FixKind: "none", CommandUnavailable: p.fix, UnavailableReasons: p.why})
		}
		f.New = level.New(f.Level, minted[f.ID], baseline)
		out = append(out, f)
	}
	return out
}

// findOutdated lists the outdated casks and apps of the input, or nothing
// before Homebrew's list of casks is downloaded.
func findOutdated(db *advisories.DB, in *Input) ([]outdated.Item, error) {
	casks, err := db.Casks()
	if errors.Is(err, advisories.ErrNotDownloaded) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	major := 0
	var pkgs []outdated.Package
	for _, p := range in.Packages {
		switch p.Ecosystem {
		case "macOS":
			major, _ = strconv.Atoi(strings.SplitN(p.Version, ".", 2)[0])
		case "Homebrew-cask", "macOS-app":
			pkgs = append(pkgs, outdated.Package{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Path: p.Path,
				Title: p.Title, Kind: p.Kind, Owner: p.Owner, BuildOnly: p.BuildOnly})
		}
	}
	return outdated.Find(pkgs, casks, major, runtime.GOARCH), nil
}

// outdatedFindings turns the outdated casks and apps into one
// informational finding per kind, with a location each.
// siteIDs are the sites of items, in order.
func outdatedFindings(res *match.Result, in *Input, items []outdated.Item, siteIDs []string, now time.Time, baseline *time.Time) []contract.Finding {
	byKind := map[string][]int{}
	for i, it := range items {
		byKind[it.Kind] = append(byKind[it.Kind], i)
	}
	if len(byKind) == 0 {
		return nil
	}
	var obs []identity.Observation
	for _, k := range slices.Sorted(maps.Keys(byKind)) {
		c := "outdated:" + k
		obs = append(obs, identity.Observation{Subject: identity.Subject{Check: c, Machine: in.Machine}, Advisories: []identity.Advisory{{ID: c}}})
	}
	ids := identity.Assign(res.Identities, obs, now)
	res.Identities, res.Events = ids.Identities, append(res.Events, ids.Events...)
	minted := map[string]time.Time{}
	for _, id := range ids.Identities {
		minted[id.ID] = id.MintedAt
	}
	a := level.Outdated()
	var out []contract.Finding
	for _, as := range ids.Findings {
		f := contract.Finding{ID: as.ID, Kind: "outdated", Check: as.Subject.Check, Machine: as.Subject.Machine,
			Aliases: []string{}, State: findings.Open, Level: a.Level, LevelReasons: slices.Clone(a.Reasons)}
		for _, i := range byKind[strings.TrimPrefix(f.Check, "outdated:")] {
			it := items[i]
			l := contract.Location{Machine: in.Machine, Site: siteIDs[i], Path: it.Path, Version: it.Installed,
				Package: it.Name, Latest: it.Latest, FixKind: "none"}
			if it.Kind == outdated.Cask {
				p := fix.UpgradeCask(it.Token)
				l.FixKind, l.Command, l.CommandUnavailable, l.UnavailableReasons = p.Kind, p.Command, p.Unavailable, contract.Reasons(p.Reason)
			} else {
				why := reason.New("update_app", it.Name, it.Latest)
				l.CommandUnavailable, l.UnavailableReasons = why.Text, contract.Reasons(why.Reason)
			}
			f.Locations = append(f.Locations, l)
		}
		f.New = level.New(f.Level, minted[f.ID], baseline)
		out = append(out, f)
	}
	return out
}
