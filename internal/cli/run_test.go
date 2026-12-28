package cli

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/activity"
	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/schedule"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/version"
)

type runEnv struct {
	st    *store.Store
	now   time.Time
	power schedule.Power
	hits  int
	paths []string
}

func newRunEnv(t *testing.T) *runEnv {
	withCorpusEnv(t)
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "d"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	e := &runEnv{st: st, now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC), power: schedule.Power{Known: true, Percent: 100}}
	// Every advisory source answers 404: the update fails, as when offline.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.hits++
		e.paths = append(e.paths, r.URL.Path)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	oldStore, oldClock, oldPower, oldUpd, oldAgent := openStore, clock, readPower, newUpdater, newAgent
	t.Cleanup(func() {
		openStore, clock, readPower, newUpdater, newAgent = oldStore, oldClock, oldPower, oldUpd, oldAgent
	})
	openStore = func() (*store.Store, error) { return st, nil }
	clock = func() time.Time { return e.now }
	readPower = func() schedule.Power { return e.power }
	newUpdater = func(cache string) *advisories.Updater {
		u := advisories.NewUpdater(cache)
		u.CVEListBase = "" // no list of every CVE
		u.OSVBase, u.KEVURL, u.HomebrewURL, u.Client = srv.URL, srv.URL+"/kev.json", srv.URL+"/brew.json", srv.Client()
		u.RedHatOVALBase, u.AlpineTrackerBase = srv.URL+"/redhat", srv.URL+"/alpine"
		u.NodeURL, u.MacOSURL, u.SafariURL, u.VSMarketplaceURL = srv.URL+"/node.json", srv.URL+"/macos.json", srv.URL+"/safari.json", srv.URL+"/vsm.md"
		u.HomebrewCaskURL, u.ReleasesURL = srv.URL+"/cask.json", srv.URL+"/releases.json"
		u.EOLNodeURL, u.EOLPythonURL, u.EOLGoURL = srv.URL+"/eol-node.json", srv.URL+"/eol-python.json", srv.URL+"/eol-go.json"
		return u
	}
	home := t.TempDir()
	newAgent = func() (*schedule.Agent, error) {
		return &schedule.Agent{Home: home, Launchctl: func(...string) ([]byte, error) { return nil, nil }}, nil
	}
	return e
}

func (e *runEnv) run() (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run([]string{"run"}, &out, &errOut)
	return code, out.String(), errOut.String()
}

func (e *runEnv) state(t *testing.T) contract.State {
	var s contract.State
	if err := e.st.ReadJSON(store.StateFile, contract.KindState, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRunSchedule(t *testing.T) {
	e := newRunEnv(t)

	// First run: both due. The update fails (offline), the scan runs.
	code, out, errOut := e.run()
	if code != ExitError || e.hits == 0 {
		t.Errorf("first run: exit %d, %d requests\n%s%s", code, e.hits, out, errOut)
	}
	s := e.state(t)
	if s.LastUpdateAttemptAt == nil || s.LastScanAttemptAt == nil || s.LastScanAt == nil || s.LastUpdateAt != nil {
		t.Errorf("state after the first run: %+v", s)
	}
	if f, _ := findings.Read(e.st); f == nil || f.Summary.Packages == 0 {
		t.Fatal("the scan wrote no findings")
	}

	// Ten minutes later nothing is due, the failed update included: it is
	// retried at its own pace, not on every wake-up.
	e.hits = 0
	e.now = e.now.Add(10 * time.Minute)
	if code, out, errOut := e.run(); code != ExitOK || e.hits != 0 || out != "" || errOut != "" {
		t.Errorf("nothing due: exit %d, %d requests\n%s%s", code, e.hits, out, errOut)
	}

	// Two hours on mains: the update again, no scan.
	e.now = e.now.Add(2 * time.Hour)
	e.run()
	s2 := e.state(t)
	if e.hits == 0 || !s2.LastUpdateAttemptAt.Equal(e.now) || !s2.LastScanAttemptAt.Equal(*s.LastScanAttemptAt) {
		t.Errorf("after two hours: %d requests, %+v", e.hits, s2)
	}

	// A day later on a low battery: the update runs, the scan waits.
	e.hits = 0
	e.now = e.now.Add(25 * time.Hour)
	e.power = schedule.Power{Known: true, OnBattery: true, Percent: 12}
	_, out, _ = e.run()
	s3 := e.state(t)
	if !strings.Contains(out, "battery at 12%") || !s3.LastScanAttemptAt.Equal(*s.LastScanAttemptAt) || e.hits == 0 {
		t.Errorf("low battery: %q, %+v", out, s3)
	}

	// Back on mains: the scan runs.
	e.power = schedule.Power{Known: true, Percent: 100}
	e.now = e.now.Add(15 * time.Minute)
	e.run()
	if s4 := e.state(t); !s4.LastScanAttemptAt.Equal(e.now) {
		t.Errorf("scan on mains: %+v", s4)
	}
}

// After an upgrade, the first run matches the saved inventory again although
// nothing is due: what the old engine wrote goes, and it does so once.
func TestRunAfterAnUpgrade(t *testing.T) {
	e := newRunEnv(t)
	old := version.Version
	t.Cleanup(func() { version.Version = old })
	version.Version = "0.1.0"
	e.run()
	before, _ := findings.Read(e.st)
	if before == nil || before.EngineVersion != "0.1.0" {
		t.Fatalf("the first scan: %+v", before)
	}

	version.Version = "0.2.0"
	e.hits = 0
	e.now = e.now.Add(time.Minute)
	// Busy: left for the next run.
	if err := e.st.Lock(); err != nil {
		t.Fatal(err)
	}
	other, err := store.New(e.st.Paths)
	if err != nil {
		t.Fatal(err)
	}
	other.LockTimeout = 50 * time.Millisecond
	mine := openStore
	openStore = func() (*store.Store, error) { return other, nil }
	if code, out, errOut := e.run(); code != ExitOK || out != "" || errOut != "" {
		t.Errorf("busy: exit %d\n%s%s", code, out, errOut)
	}
	openStore = mine
	e.st.Unlock()

	code, out, errOut := e.run()
	after, _ := findings.Read(e.st)
	if code != ExitOK || !strings.Contains(out, "Matched again") || errOut != "" || e.hits != 0 {
		t.Errorf("exit %d, %d requests\n%s%s", code, e.hits, out, errOut)
	}
	if after.EngineVersion != "0.2.0" || !after.Scan.FinishedAt.Equal(before.Scan.FinishedAt) || len(after.Findings) != len(before.Findings) {
		t.Errorf("after: %s, %v, %d findings; before: %v, %d", after.EngineVersion, after.Scan.FinishedAt, len(after.Findings), before.Scan.FinishedAt, len(before.Findings))
	}
	if code, out, _ := e.run(); code != ExitOK || out != "" {
		t.Errorf("again: exit %d\n%s", code, out)
	}
}

// A server that does not answer keeps its findings; one that was removed
// does not, whether HeedGuard removes it now or an older engine did.
func TestRemovedServer(t *testing.T) {
	e := newRunEnv(t)
	e.run()
	mac, _ := findings.Read(e.st)
	if mac == nil {
		t.Fatal("no findings")
	}
	locked := func(write func() error) {
		t.Helper()
		if err := e.st.Lock(); err != nil {
			t.Fatal(err)
		}
		defer e.st.Unlock()
		if err := write(); err != nil {
			t.Fatal(err)
		}
	}
	servers := func(aliases ...string) {
		c, err := config.Load(e.st)
		if err != nil {
			t.Fatal(err)
		}
		c.Servers = nil
		for _, a := range aliases {
			c.Servers = append(c.Servers, contract.Server{Alias: a, Mode: "agentless", DeployPaths: []string{}})
		}
		locked(func() error { return config.Save(e.st, c) })
	}
	// Both servers were read before; now neither answers.
	servers("db", "web")
	doc := *mac
	doc.Findings, doc.Sites, doc.NotVerifiable, doc.Scan.Machines = slices.Clone(mac.Findings), slices.Clone(mac.Sites), slices.Clone(mac.NotVerifiable), slices.Clone(mac.Scan.Machines)
	in, err := scan.Load(e.st.Paths.Cache)
	if err != nil || in == nil {
		t.Fatal(err)
	}
	macTotal := in.Total()
	for i, a := range []string{"db", "web"} {
		doc.Findings = append(doc.Findings, contract.Finding{ID: fmt.Sprintf("F-000000000%d", i), Kind: "vulnerability", State: "open", Level: "warning",
			Machine: a, Ecosystem: "Debian:13", Package: "openssl", FirstSeen: e.now, LastSeen: e.now,
			Locations: []contract.Location{{Machine: a, Path: "/var/lib/dpkg/status", Version: "3.0"}}})
		doc.Sites = append(doc.Sites, contract.Site{ID: "s-" + a, Machine: a, Kind: "server", Name: a})
		doc.NotVerifiable = append(doc.NotVerifiable, contract.NotVerifiable{Machine: a, Check: "exposure", Reason: "unreadable"})
		doc.Scan.Machines = append(doc.Scan.Machines, contract.MachineScanned{ID: a, Name: a, Kind: "server", ScannedAt: e.now, Packages: 7, Status: "ok"})
		in.Servers = append(in.Servers, scan.ServerScan{ID: a, ScannedAt: e.now, Status: "unreachable", Ecosystem: "Debian:13", Entries: 1, Packages: 7})
		in.Packages = append(in.Packages, scan.Package{Machine: a, Ecosystem: "Debian:13", Name: "openssl", Version: "3.0", Path: "/var/lib/dpkg/status"})
		in.Counts["Debian:13"]++
	}
	doc.Summary.Packages += 14
	locked(func() error {
		return errors.Join(findings.Write(e.st, &doc), scan.Save(e.st.Paths.Cache, *in))
	})
	about := func(alias string) (n int) {
		f, _ := findings.Read(e.st)
		for _, x := range f.Findings {
			if x.Machine == alias {
				n++
			}
		}
		for _, x := range f.NotVerifiable {
			if x.Machine == alias && x.Check == "exposure" {
				n++
			}
		}
		for _, x := range f.Scan.Machines {
			if x.ID == alias {
				n++
			}
		}
		return n
	}
	match := func() {
		in, err := scan.Load(e.st.Paths.Cache)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := scan.Evaluate(e.st, advisories.Open(e.st.Paths.Cache), in, scan.Options{Run: "r", Now: e.now}); err != nil {
			t.Fatal(err)
		}
	}

	// Removed by the user: gone at once.
	oldInter, oldInput := interactive, confirmInput
	t.Cleanup(func() { interactive, confirmInput = oldInter, oldInput })
	interactive, confirmInput = func() bool { return true }, strings.NewReader("db\n")
	oldNotify := notify
	t.Cleanup(func() { notify = oldNotify })
	notify = func(string, string) error { return nil }
	var out, errOut bytes.Buffer
	if code := Run([]string{"config", "remove-server", "db"}, &out, &errOut); code != ExitOK || !strings.Contains(out.String(), "Its findings are gone") {
		t.Fatalf("remove-server: exit %d\n%s%s", code, &out, &errOut)
	}
	after, _ := findings.Read(e.st)
	if about("db") != 0 || about("web") == 0 || after.Summary.Packages != doc.Summary.Packages-7 || after.Summary.Counts.Warning != mac.Summary.Counts.Warning+1 {
		t.Errorf("after removing db: %d of it, %d of web, %+v", about("db"), about("web"), after.Summary)
	}

	// The saved inventory still has it, and web does not answer.
	match()
	if about("db") != 0 {
		t.Error("the next match brought db back")
	}
	if f, _ := findings.Read(e.st); !slices.ContainsFunc(f.Findings, func(x contract.Finding) bool { return x.Machine == "web" && x.State == "open" }) {
		t.Error("web does not answer and lost its findings")
	}

	// As an older engine left it: out of the configuration, findings kept.
	servers()
	match()
	f, _ := findings.Read(e.st)
	if about("web") != 0 || f.Summary.Packages != macTotal || f.Summary.Counts.Resolved != mac.Summary.Counts.Resolved {
		t.Errorf("web, removed before: %d left, %+v", about("web"), f.Summary)
	}
}

// A run while another holds the lock leaves the work to it.
func TestRunBusy(t *testing.T) {
	e := newRunEnv(t)
	if err := e.st.Lock(); err != nil {
		t.Fatal(err)
	}
	other, _ := store.New(e.st.Paths)
	other.LockTimeout = 50 * time.Millisecond
	openStore = func() (*store.Store, error) { return other, nil }
	code, out, _ := e.run()
	e.st.Unlock()
	if code != ExitOK || !strings.Contains(out, "in progress") || e.hits != 0 {
		t.Errorf("busy: exit %d, %q, %d requests", code, out, e.hits)
	}
}

// writePhase1Agent leaves the LaunchAgent that the beta's `schedule install`
// wrote, and a launchd that knows it while its plist is there.
func writePhase1Agent(t *testing.T) *schedule.Agent {
	t.Helper()
	a := &schedule.Agent{Home: t.TempDir()}
	a.Launchctl = func(args ...string) ([]byte, error) {
		if _, err := os.Stat(a.PlistPath()); args[0] == "print" && err != nil {
			return nil, err
		}
		return nil, nil
	}
	newAgent = func() (*schedule.Agent, error) { return a, nil }
	if err := os.MkdirAll(filepath.Dir(a.PlistPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.PlistPath(), []byte("<array>\n<string>/bin/ls</string>\n<string>run</string>\n</array>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestScheduleCommand(t *testing.T) {
	newRunEnv(t)
	a := writePhase1Agent(t)
	var out, errOut bytes.Buffer
	for _, args := range [][]string{{"schedule"}, {"schedule", "install"}} {
		if code := Run(args, &out, &errOut); code != ExitError || !strings.Contains(errOut.String(), "usage:") {
			t.Errorf("%v: %d %s", args, code, errOut.String())
		}
		errOut.Reset()
	}
	Run([]string{"schedule", "status"}, &out, &errOut)
	if !strings.Contains(out.String(), "Installed and loaded") || !strings.Contains(out.String(), "Runs: /bin/ls") {
		t.Errorf("status: %s", out.String())
	}
	if code := Run([]string{"schedule", "uninstall"}, &out, &errOut); code != ExitOK || a.Status().Installed {
		t.Errorf("uninstall: %d", code)
	}
	out.Reset()
	Run([]string{"schedule", "status"}, &out, &errOut)
	if !strings.Contains(out.String(), "not installed") {
		t.Errorf("status after uninstall: %s", out.String())
	}
}

// retire removes the agent of the command-line beta and logs it once; with nothing
// installed it says nothing and logs nothing.
func TestScheduleRetire(t *testing.T) {
	e := newRunEnv(t)
	a := writePhase1Agent(t)
	var out, errOut bytes.Buffer
	out.Reset()
	if code := Run([]string{"schedule", "retire"}, &out, &errOut); code != ExitOK ||
		!strings.Contains(out.String(), "dev.heedguard.engine") || !strings.Contains(out.String(), "/bin/ls") {
		t.Fatalf("retire: %d %q %s", code, out.String(), errOut.String())
	}
	if a.Status().Installed {
		t.Errorf("the plist is still at %s", a.PlistPath())
	}
	out.Reset()
	if code := Run([]string{"schedule", "retire"}, &out, &errOut); code != ExitOK || out.Len() != 0 {
		t.Errorf("second retire: %d %q", code, out.String())
	}
	runs, _, err := activity.Read(e.st, e.now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var lines []contract.Activity
	for _, r := range runs {
		lines = append(lines, r.Lines...)
	}
	if len(lines) != 1 || lines[0].Type != "config" || lines[0].Key != "schedule.phase1_agent" ||
		lines[0].Change != "removed" || lines[0].Detail != "/bin/ls" || lines[0].Origin == nil || lines[0].Origin.Via != "app" {
		t.Errorf("activity: %+v", lines)
	}
}

// With their check off, update asks for neither Homebrew's list of casks nor
// HeedGuard's own releases, even when told to.
func TestChecksOff(t *testing.T) {
	for _, c := range []struct{ key, eco, path string }{
		{"checks.app_versions", advisories.HomebrewCasks, "/cask.json"},
		{"checks.own_version", advisories.Releases, "/releases.json"},
	} {
		t.Run(c.key, func(t *testing.T) {
			e := newRunEnv(t)
			update := func(args ...string) []string {
				t.Helper()
				e.paths = nil
				var out, errOut bytes.Buffer
				Run(append([]string{"update"}, args...), &out, &errOut)
				return e.paths
			}
			if p := update("--ecosystems", c.eco); !slices.Contains(p, c.path) {
				t.Fatalf("on: %v", p)
			}
			cfg := config.Default()
			if err := config.Set(&cfg, c.key, "false"); err != nil {
				t.Fatal(err)
			}
			if err := e.st.Lock(); err != nil {
				t.Fatal(err)
			}
			err := config.Save(e.st, cfg)
			e.st.Unlock()
			if err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"--ecosystems", c.eco}, nil} {
				if p := update(args...); slices.Contains(p, c.path) || len(p) == 0 {
					t.Errorf("off, %v: %v", args, p)
				}
			}
		})
	}
}
