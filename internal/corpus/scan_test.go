package corpus

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	engine "github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/status"
	"github.com/heedguard/heedguard/internal/store"
)

// The malicious package installed, with and without an install script, next
// to the corpus's lockfile. The copies are made here: in the repo they would
// be real findings for whoever scans the clone, test data or not.
func TestInstalledMalicious(t *testing.T) {
	cache, dir := corpusCache(t), t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "data"), Config: filepath.Join(dir, "data"), Cache: cache})
	if err != nil {
		t.Fatal(err)
	}
	lock, err := os.ReadFile(filepath.Join(corpusDir, "npm", "malicious", "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	projects := filepath.Join(dir, "projects")
	for name, scripts := range map[string]string{"plain": "", "script": `, "scripts": {"postinstall": "true"}`} {
		pkg := filepath.Join(projects, name, "node_modules", "flatmap-stream")
		if err := os.MkdirAll(pkg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(projects, name, "package-lock.json"), lock, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pkg, "package.json"), []byte(`{"name": "flatmap-stream", "version": "0.1.1"`+scripts+`}`), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, _ := filepath.Abs(corpusDir)
	cfg := config.Default()
	npm := filepath.Join(root, "npm")
	cfg.WatchedFolders = []contract.WatchedFolder{{Path: projects}, {Path: npm}}
	// Marked by the user, and still real where it is installed.
	cfg.TestData = []string{projects, npm}
	if err := st.Lock(); err != nil {
		t.Fatal(err)
	}
	err = config.Save(st, cfg)
	st.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	in := engine.Collect(corpusEnv(t, root), cfg, "test", now)
	rep, err := engine.Evaluate(st, openDB(t, cache), &in, engine.Options{EngineVersion: "test", Run: "r", Now: now, Full: true})
	if err != nil {
		t.Fatal(err)
	}
	install := map[string]string{}
	for _, f := range rep.Findings.Findings {
		if f.Package != "flatmap-stream" || f.Kind != "malicious" {
			continue
		}
		if f.Level != "urgent" || !f.CountsForIcon {
			t.Errorf("%s: %s, counts for the icon: %t", f.ID, f.Level, f.CountsForIcon)
		}
		for _, l := range f.Locations {
			install[filepath.Base(filepath.Dir(l.Path))] = l.Install
		}
	}
	if want := map[string]string{"plain": "", "script": "script", "malicious": "absent"}; !maps.Equal(install, want) {
		t.Errorf("installed: %v, want %v", install, want)
	}
	commands := 0
	for _, s := range rep.Findings.Sites {
		if s.Command == nil {
			continue
		}
		commands++
		if strings.Contains(s.Command.Text, npm) {
			t.Errorf("the command of %s touches test data: %s", s.Path, s.Command.Text)
		}
	}
	if commands == 0 {
		t.Error("no site has a command")
	}
}

// The whole pipeline of `heedguard scan` over the corpus finds what the
// matcher finds, keeps its finding IDs across runs, and an `update` run
// over the saved inventory gives the same findings.
func TestScanPipeline(t *testing.T) {
	cache := corpusCache(t)
	_, res := scan(t, cache)
	want := map[string]bool{}
	for _, d := range detections(t, res) {
		want[strings.Join([]string{d.eco, d.pkg, d.version, d.file, d.id}, " ")] = true
	}

	root, _ := filepath.Abs(corpusDir)
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "data"), Config: filepath.Join(dir, "data"), Cache: cache})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.WatchedFolders = []contract.WatchedFolder{{Path: root, Exclude: []string{"advisories", "servers"}}}
	for _, a := range serverAliases(t) {
		cfg.Servers = append(cfg.Servers, contract.Server{Alias: a, Mode: "agentless", DeployPaths: []string{}})
	}
	// The match forgets the servers that are not in the configuration.
	if err := st.Lock(); err != nil {
		t.Fatal(err)
	}
	err = config.Save(st, cfg)
	st.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	env := corpusEnv(t, root)
	now := time.Now().UTC().Truncate(time.Second)
	in := engine.Collect(env, cfg, "test", now)
	if in.Status != "ok" || len(in.Errors) > 0 {
		t.Fatalf("collect: %s %v", in.Status, in.Errors)
	}
	collectServers(t, &in)
	run := func(in *engine.Input, at time.Time, full bool, prev engine.Versions) *contract.Findings {
		t.Helper()
		rep, err := engine.Evaluate(st, openDB(t, cache), in, engine.Options{
			EngineVersion: "test", Run: advisories.RunID(at), Now: at, Full: full, Previous: prev})
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Errors) > 0 {
			t.Fatalf("evaluate: %v", rep.Errors)
		}
		return rep.Findings
	}
	first := run(&in, now, true, nil)

	// A finding is one vulnerability: its advisories are aliases, and a
	// location may be in range of only some of them. So every detection
	// must fall in a finding at its location, and every location of a
	// finding must have at least one of its advisories detected.
	got := map[string]bool{}
	for _, f := range first.Findings {
		if f.Kind != "advisory" && f.Kind != "malicious" {
			continue
		}
		for _, l := range f.Locations {
			rel, _ := filepath.Rel(root, l.Path)
			if f.Machine != "" {
				rel = f.Machine + ":" + l.Path // a server's
			}
			if filepath.Base(rel) == ".claude.json" {
				continue // MCP servers: checked below
			}
			hit := false
			for _, a := range f.Advisories {
				k := strings.Join([]string{f.Ecosystem, f.Package, l.Version, filepath.ToSlash(rel), a.ID}, " ")
				got[k] = true
				hit = hit || want[k]
			}
			if !hit {
				t.Errorf("%s at %s %s: none of its advisories was found by the matcher", f.ID, rel, l.Version)
			}
		}
	}
	// What the disk says of the malicious package in each project.
	install := map[string]string{}
	for _, f := range first.Findings {
		for _, l := range f.Locations {
			if f.Package == "flatmap-stream" && f.Kind == "malicious" {
				install[filepath.Base(filepath.Dir(l.Path))] = l.Install
			} else if l.Install != "" && f.Kind != "malicious" {
				t.Errorf("%s %s: install is %q", f.Kind, f.Package, l.Install)
			}
		}
	}
	if want := map[string]string{"malicious": "absent"}; !maps.Equal(install, want) {
		t.Errorf("installed: %v, want %v", install, want)
	}
	var miss []string
	for k := range want {
		if !got[k] {
			miss = append(miss, k)
		}
	}
	sort.Strings(miss)
	if len(miss) > 0 {
		t.Errorf("found by the matcher, missing from findings.json:\n%s", strings.Join(miss, "\n"))
	}
	if code := status.Code(first, now, false); code != status.Urgent {
		t.Errorf("status of the corpus: %d, want urgent (it has malicious packages)", code)
	}
	if first.BaselineAt == nil {
		t.Error("the first full scan sets the baseline")
	}
	onDisk, err := findings.Read(st)
	if err != nil || onDisk == nil || len(onDisk.Findings) != len(first.Findings) {
		t.Fatalf("findings.json: %v", err)
	}

	// Servers: one site per server, fixed inside it with its
	// package manager.
	servers := map[string]string{}
	for _, s := range first.Sites {
		if s.Kind != "server" {
			continue
		}
		cmd := ""
		if s.Command != nil {
			cmd, _, _ = strings.Cut(s.Command.Text, " '")
		}
		servers[s.Machine] = cmd
	}
	for machine, want := range map[string]string{
		"debian-12":    "sudo apt-get update && sudo apt-get install --only-upgrade",
		"ubuntu-noble": "sudo apt-get update && sudo apt-get install --only-upgrade",
		"alpine-3.18":  "sudo apk upgrade --update-cache",
		"rocky-9":      "sudo dnf upgrade",
		"alma-9":       "sudo dnf upgrade",
	} {
		if servers[machine] != want {
			t.Errorf("server site %s: %q, want %q (all: %v)", machine, servers[machine], want, servers)
		}
	}

	// Runtimes: one site per install, with its version manager's command
	// and the highest fix of its findings.
	runtimes := map[string]string{}
	for _, s := range first.Sites {
		if rel, _ := filepath.Rel(root, s.Path); strings.HasPrefix(rel, "runtimes/") {
			cmd := ""
			if s.Command != nil {
				cmd = s.Command.Text
			}
			runtimes[s.Name] = cmd
		}
	}
	for name, want := range map[string]string{
		"nvm node v22.10.0":         "nvm install '22.23.4' && nvm uninstall '22.10.0'",
		"pyenv python 3.12.4":       "pyenv install '3.12.14' && pyenv uninstall -f '3.12.4'",
		"golang.org/dl go go1.22.0": "",
	} {
		if got, ok := runtimes[name]; !ok || (want != "" && got != want) {
			t.Errorf("runtime site %q: %q, want %q (sites: %v)", name, got, want, runtimes)
		}
	}

	// macOS and Safari: a system site and an app site, fixed with Software
	// Update, never with a command.
	apple := map[string]string{}
	sites := map[string]contract.Site{}
	for _, s := range first.Sites {
		sites[s.ID] = s
	}
	for _, f := range first.Findings {
		if f.Ecosystem != "macOS" && f.Ecosystem != "Safari" {
			continue
		}
		for _, l := range f.Locations {
			s := sites[l.Site]
			if l.Command != nil || s.Command != nil {
				t.Errorf("%s has a command", f.Ecosystem)
			}
			apple[s.Kind+" "+s.Name+" "+f.Fix.Versions[0]] = l.CommandUnavailable
		}
	}
	for k, want := range map[string]string{
		"system macOS 26.7.2": "update macOS to 26.7.2 in System Settings › General › Software Update",
		"system macOS 26.7.3": "update macOS to 26.7.3 in System Settings › General › Software Update",
		"app Safari 27.2":     "update Safari to 27.2 in System Settings › General › Software Update; if it is not offered, this macOS no longer gets Safari's fixes",
	} {
		if apple[k] != want {
			t.Errorf("%s: %q (all: %v)", k, apple[k], apple)
		}
	}
	if len(apple) != 5 {
		t.Errorf("macOS and Safari: %v", apple)
	}

	// Editor extensions: malicious or removed, fixed by uninstalling with
	// the editor's own program; one site per editor.
	exts := map[string]string{}
	for _, f := range first.Findings {
		if f.Ecosystem != "VSCode" && f.Ecosystem != "VSMarketplace" {
			continue
		}
		for _, l := range f.Locations {
			s := sites[l.Site]
			cmd := ""
			if l.Command != nil {
				cmd = l.Command.Text
			}
			exts[f.Package] = f.Level + " " + s.Kind + " " + s.Name + " | " + cmd
		}
	}
	for pkg, want := range map[string]string{
		"nrwl.angular-console":               "urgent app VS Code | code --uninstall-extension 'Nrwl.angular-console'",
		"open-vsx.org/sissel.shopify-liquid": "urgent app Cursor | cursor --uninstall-extension 'sissel.shopify-liquid'",
		"sternisha.simple-light-pink-theme":  "urgent app VS Code | code --uninstall-extension 'sternisha.simple-light-pink-theme'",
		"rufp.rufp-plugin":                   "warning app VS Code | code --uninstall-extension 'rufp.rufp-plugin'",
	} {
		if exts[pkg] != want {
			t.Errorf("%s: %q, want %q", pkg, exts[pkg], want)
		}
	}
	if len(exts) != 4 {
		t.Errorf("extensions: %v", exts)
	}

	// Outdated casks and apps: one informational finding per kind.
	// Not outdated: blackhole-2ch (the latest), ghostty@tip (its app's
	// version does not compare), Pencil (another app of that name: its
	// bundle ID is not the cask's), Steam (only a build number) and
	// Obsidian (from the App Store).
	old := map[string]string{}
	for _, f := range first.Findings {
		if f.Kind != "outdated" {
			continue
		}
		if f.Level != "info" {
			t.Errorf("%s: level %s", f.Check, f.Level)
		}
		for _, l := range f.Locations {
			cmd := l.CommandUnavailable
			if l.Command != nil {
				cmd = l.Command.Text
			}
			old[f.Check+" "+l.Package] = l.Version + " → " + l.Latest + " | " + cmd
		}
	}
	for k, want := range map[string]string{
		"outdated:cask kid3":         "3.9.7 → 3.10.2 | brew upgrade --cask 'kid3'",
		"outdated:cask skim":         "1.7.13 → 1.7.20 | brew upgrade --cask 'skim'",
		"outdated:cask unity-cli":    "1.0.0-beta.13 → 1.3.0 | brew upgrade --cask 'unity-cli'",
		"outdated:app Google Chrome": "158.0.8127.108 → 159.0.8154.59 | update Google Chrome to 159.0.8154.59 from the app or its website",
	} {
		if old[k] != want {
			t.Errorf("%s: %q, want %q", k, old[k], want)
		}
	}
	if len(old) != 4 {
		t.Errorf("outdated: %v", old)
	}

	// MCP servers pinned to a version are matched like any other package:
	// axios 1.14.1 is malicious; the server @latest is not
	// verifiable.
	mcp := map[string]string{}
	for _, f := range first.Findings {
		for _, l := range f.Locations {
			if filepath.Base(l.Path) != ".claude.json" || f.Kind == "posture" {
				continue
			}
			cmd := l.CommandUnavailable
			if l.Command != nil {
				cmd = l.Command.Text
			}
			s := sites[l.Site]
			mcp[f.Kind+" "+f.Ecosystem+" "+f.Package+" "+l.Version] = cmd + " | " + s.Kind + " " + s.Name
		}
	}
	for k, want := range map[string]string{
		"malicious npm axios 1.14.1":    `no fix published: remove the MCP server "http-client" from this file | system Claude Code`,
		"advisory npm axios 1.14.1":     "axios@1.20.0 | system Claude Code",
		"advisory PyPI requests 2.19.1": "requests==2.33.0 | system Claude Code",
	} {
		if mcp[k] != want {
			t.Errorf("MCP %s: %q, want %q", k, mcp[k], want)
		}
	}
	if len(mcp) != 3 {
		t.Errorf("MCP: %v", mcp)
	}
	unpinned := false
	for _, nv := range first.NotVerifiable {
		unpinned = unpinned || nv.Check == "mcp:unpinned" && nv.Detail == "1 MCP servers"
	}
	if !unpinned {
		t.Errorf("not verifiable: %v", first.NotVerifiable)
	}

	// Runtime lines without support: Go 1.22 is older than the two
	// supported releases; Node.js 22 (LTS) and Python 3.12 (security) are
	// supported.
	eol := map[string]string{}
	for _, f := range first.Findings {
		if f.Kind != "eol" {
			continue
		}
		for _, l := range f.Locations {
			rel, _ := filepath.Rel(root, l.Path)
			eol[f.Check+" "+filepath.ToSlash(rel)] = f.Level + " " + f.Support.MoveTo + " | " + l.CommandUnavailable
		}
	}
	if len(eol) != 1 || eol["eol:go:1.22 runtimes/sdk/go1.22.0"] != "warning 1.27 | Go 1.22 no longer gets security fixes: move to Go 1.27" {
		t.Errorf("eol: %v", eol)
	}

	ids := func(f *contract.Findings) []string {
		var out []string
		for _, fd := range f.Findings {
			out = append(out, fd.ID+" "+fd.State)
		}
		sort.Strings(out)
		return out
	}

	// A second scan of the same machine keeps every ID and first sighting,
	// and logs no inventory change.
	if err := engine.Save(cache, in); err != nil {
		t.Fatal(err)
	}
	prev, err := engine.LoadVersions(cache)
	if err != nil || len(prev) == 0 {
		t.Fatalf("LoadVersions: %d, %v", len(prev), err)
	}
	later := now.Add(time.Hour)
	again := engine.Collect(env, cfg, "test", later)
	collectServers(t, &again)
	second := run(&again, later, true, prev)
	if !slices.Equal(ids(first), ids(second)) {
		t.Errorf("IDs changed between two scans:\n%v\n%v", ids(first), ids(second))
	}
	for i := range second.Findings {
		if !second.Findings[i].FirstSeen.Equal(first.Findings[i].FirstSeen) {
			t.Errorf("%s: first seen moved", second.Findings[i].ID)
		}
	}
	// The two scans are an hour apart: after 23:00 they log to two days.
	lines, _ := st.ReadActivity(now.Local().Format("2006-01-02"))
	if day := later.Local().Format("2006-01-02"); day != now.Local().Format("2006-01-02") {
		more, _ := st.ReadActivity(day)
		lines = append(lines, more...)
	}
	scans := 0
	for _, l := range lines {
		var a contract.Activity
		json.Unmarshal(l, &a)
		if a.Type == "scan" {
			scans++
			if a.Run == advisories.RunID(later) && (a.Changes == nil || a.Changes.Installed.Count+a.Changes.Updated.Count+a.Changes.Removed.Count != 0) {
				t.Errorf("second scan logged changes: %+v", a.Changes)
			}
		}
	}
	if scans != 2 {
		t.Errorf("%d scan lines, want 2", scans)
	}

	// update matches the saved inventory again without moving the scan.
	saved, err := engine.Load(cache)
	if err != nil || saved == nil || len(saved.Packages) != len(again.Packages) {
		t.Fatalf("Load: %v", err)
	}
	third := run(saved, later.Add(time.Hour), false, nil)
	if !slices.Equal(ids(second), ids(third)) {
		t.Errorf("IDs changed after matching the saved inventory")
	}
	if !third.Scan.FinishedAt.Equal(second.Scan.FinishedAt) {
		t.Errorf("an update moved the scan time: %s → %s", second.Scan.FinishedAt, third.Scan.FinishedAt)
	}

	// With the app version check off, the outdated findings are forgotten,
	// not resolved.
	off := config.Default()
	off.Checks.AppVersions = false
	if err := st.Lock(); err != nil {
		t.Fatal(err)
	}
	err = config.Save(st, off)
	st.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	fourth := run(saved, later.Add(2*time.Hour), false, nil)
	for _, f := range fourth.Findings {
		if f.Kind == "outdated" {
			t.Errorf("check off: %s %s", f.Check, f.State)
		}
	}
	if len(fourth.Findings) == 0 {
		t.Error("check off: no findings at all")
	}
}
