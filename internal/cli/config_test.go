package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/sshconf"
	"github.com/heedguard/heedguard/internal/store"
)

type configEnv struct {
	st       *store.Store
	notified []string
	inter    bool
	app      bool
}

func newConfigEnv(t *testing.T) *configEnv {
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "cfg"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	e := &configEnv{st: st}
	oldStore, oldClock, oldInter, oldNotify, oldInput, oldApp := openStore, clock, interactive, notify, confirmInput, fromApp
	t.Cleanup(func() {
		openStore, clock, interactive, notify, confirmInput, fromApp = oldStore, oldClock, oldInter, oldNotify, oldInput, oldApp
	})
	fromApp = func() bool { return e.app }
	openStore = func() (*store.Store, error) { return st, nil }
	clock = func() time.Time { return time.Date(2026, 12, 11, 10, 0, 0, 0, time.Local) }
	interactive = func() bool { return e.inter }
	notify = func(title, body string) error { e.notified = append(e.notified, body); return nil }
	return e
}

func (e *configEnv) run(input string, args ...string) (int, string, string) {
	confirmInput = strings.NewReader(input)
	var out, errOut bytes.Buffer
	code := Run(append([]string{"config"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func (e *configEnv) lines(t *testing.T) []contract.Activity {
	raw, err := e.st.ReadActivity("2026-12-11")
	if err != nil {
		t.Fatal(err)
	}
	var out []contract.Activity
	for _, l := range raw {
		var a contract.Activity
		json.Unmarshal(l, &a)
		out = append(out, a)
	}
	return out
}

func TestConfigCommand(t *testing.T) {
	e := newConfigEnv(t)
	repos, _ := filepath.EvalSymlinks(t.TempDir())

	code, out, _ := e.run("", "--json")
	var c contract.Config
	if err := json.Unmarshal([]byte(out), &c); code != 0 || err != nil || c.Schedule.Scan != "24h" {
		t.Fatalf("defaults: exit %d, %v, %s", code, err, out)
	}
	if code, _, errOut := e.run("", "add-folder", repos, "--exclude", "vendor,dist"); code != 0 {
		t.Fatalf("add-folder: %s", errOut)
	}
	if code, _, errOut := e.run("", "set", "schedule.scan", "12h"); code != 0 {
		t.Fatalf("set: %s", errOut)
	}
	if code, _, _ := e.run("", "set", "schedule.scan", "1m"); code != ExitError {
		t.Error("an out-of-range value was accepted")
	}
	got, _ := config.Load(e.st)
	if len(got.WatchedFolders) != 1 || got.WatchedFolders[0].Path != repos || got.Schedule.Scan != "12h0m0s" {
		t.Errorf("saved config: %+v", got)
	}
	_, text, _ := e.run("")
	// The output fits in 80 columns, so a long temporary path is split
	// across lines: compare without the spacing.
	flat := strings.Join(strings.Fields(text), "")
	if !strings.Contains(flat, repos+"(skippingdist,vendor)") || !strings.Contains(text, "scan every 12h0m0s") {
		t.Errorf("readable output:\n%s", text)
	}

	// Removing needs someone at a terminal who types the folder's name.
	if code, _, errOut := e.run("", "remove-folder", repos); code != ExitError || !strings.Contains(errOut, "needs you at a terminal") {
		t.Errorf("non-interactive removal: exit %d, %s", code, errOut)
	}
	e.inter = true
	if code, _, errOut := e.run("repos\n", "remove-folder", repos); code != ExitError || !strings.Contains(errOut, "not confirmed") {
		t.Errorf("wrong confirmation: exit %d, %s", code, errOut)
	}
	if got, _ := config.Load(e.st); len(got.WatchedFolders) != 1 {
		t.Fatal("a refused removal changed the config")
	}
	if code, _, errOut := e.run(filepath.Base(repos)+"\n", "remove-folder", repos); code != 0 {
		t.Fatalf("confirmed removal: %s", errOut)
	}
	if got, _ := config.Load(e.st); len(got.WatchedFolders) != 0 {
		t.Error("the folder is still watched")
	}
	if len(e.notified) != 1 || !strings.Contains(e.notified[0], repos) {
		t.Errorf("notifications: %q", e.notified)
	}

	// One config line per change that was saved, with its key and origin.
	var keys []string
	for _, l := range e.lines(t) {
		if l.Type != "config" || l.Origin == nil || l.Origin.Via != "cli" {
			t.Errorf("line %+v", l)
			continue
		}
		keys = append(keys, l.Key)
	}
	if strings.Join(keys, " ") != "watched_folders schedule.scan watched_folders" {
		t.Errorf("logged keys: %q", keys)
	}
}

func TestConfigUsage(t *testing.T) {
	e := newConfigEnv(t)
	for _, args := range [][]string{{"add-folder"}, {"set", "x"}, {"remove-folder"}, {"servers"}, {"--yaml"}} {
		if code, _, errOut := e.run("", args...); code != ExitError || !strings.Contains(errOut, "schedule.scan") {
			t.Errorf("%q: exit %d, %s", args, code, errOut)
		}
	}
	if code, _, errOut := e.run("", "set", "nope", "1"); code != ExitError || !strings.Contains(errOut, "unknown setting") {
		t.Errorf("unknown key: exit %d, %s", code, errOut)
	}
}

// add-server takes an alias of the SSH configuration, says where it will
// connect and through what proxy, and refuses anything else; remove-server
// needs a person who types the alias.
func TestConfigServers(t *testing.T) {
	e := newConfigEnv(t)
	old := resolveHost
	t.Cleanup(func() { resolveHost = old })
	resolveHost = func(alias string) (sshconf.Host, error) {
		if _, err := sshconf.ParseDestination(alias); err != nil {
			return sshconf.Host{}, err
		}
		switch alias {
		case "web-01":
			return sshconf.Host{Alias: alias, HostName: "203.0.113.7", User: "deploy", Port: "2222", ProxyJump: "bastion"}, nil
		case "db":
			return sshconf.Host{Alias: alias, HostName: "db.internal", Port: "22"}, nil
		case "pass", "pass2":
			return sshconf.Host{Alias: alias, HostName: "pass.internal", Prompts: []string{"its SSH agent is 1Password's, which asks to approve each use"}}, nil
		}
		return sshconf.Host{Alias: alias, HostName: alias, NotConfigured: true}, nil
	}

	code, out, errOut := e.run("", "add-server", "web-01", "--deploy-path", "/srv/www,/srv/api")
	if code != 0 || !strings.Contains(out, "web-01 connects to deploy@203.0.113.7:2222") || !strings.Contains(out, "through ProxyJump bastion") {
		t.Fatalf("add-server: exit %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := e.run("", "add-server", "db"); code != 0 || !strings.Contains(out, "db connects to db.internal\n") || strings.Contains(out, "through") {
		t.Errorf("add-server db: %s", out)
	}
	for _, bad := range [][]string{
		{"add-server", "-oProxyCommand=touch /tmp/x"},
		{"add-server", "ana@web:99999"},
		{"add-server", "local"},
		{"add-server", "web-01"},
		{"add-server", "other", "--deploy-path", "/srv/$(id)"},
		{"add-server"},
	} {
		if code, _, _ := e.run("", bad...); code != ExitError {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, _, errOut := e.run("", "add-server", "ana@web\x1b[2J"); !strings.Contains(errOut, "write a server as") || strings.Contains(errOut, "2J") {
		t.Errorf("bad destination: %q", errOut)
	}
	got, _ := config.Load(e.st)
	if len(got.Servers) != 2 || got.Servers[1].Alias != "web-01" || strings.Join(got.Servers[1].DeployPaths, " ") != "/srv/api /srv/www" {
		t.Fatalf("saved: %+v", got.Servers)
	}
	if _, text, _ := e.run(""); !strings.Contains(text, "web-01  (deploys in /srv/api, /srv/www)") {
		t.Errorf("readable output:\n%s", text)
	}

	// Connecting may ask for approval: said before saving, and scheduled
	// scans leave it out unless allowed.
	if code, out, _ := e.run("", "add-server", "pass"); code != 0 || !strings.Contains(out, "1Password's") ||
		!strings.Contains(out, "scheduled scans leave it out") || !strings.Contains(out, "--allow-prompts") {
		t.Errorf("add-server pass: %s", out)
	}
	if code, out, _ := e.run("", "add-server", "pass2", "--allow-prompts"); code != 0 || !strings.Contains(out, "Scheduled scans will read it anyway") {
		t.Errorf("add-server pass2: %s", out)
	}
	if got, _ := config.Load(e.st); len(got.Servers) != 4 || got.Servers[1].AllowPrompts || !got.Servers[2].AllowPrompts {
		t.Errorf("allow_prompts: %+v", got.Servers)
	}
	if _, text, _ := e.run(""); !strings.Contains(text, "pass2  (read in scheduled scans even if it asks for approval)") {
		t.Errorf("readable output:\n%s", text)
	}
	e.inter = true
	for _, a := range []string{"pass", "pass2"} {
		if code, _, errOut := e.run(a+"\n", "remove-server", a); code != 0 {
			t.Fatalf("remove %s: %s", a, errOut)
		}
	}
	// Without an entry in the SSH configuration; a plain name that
	// may be a mistyped alias says so.
	if code, out, errOut := e.run("", "add-server", "ana@203.0.113.9:2222"); code != 0 || strings.Contains(out, "not in ~/.ssh/config") {
		t.Errorf("add-server with user and port: exit %d\n%s%s", code, out, errOut)
	}
	if got, _ := config.Load(e.st); got.Servers[0].Alias != "ana@203.0.113.9:2222" {
		t.Errorf("saved: %+v", got.Servers)
	}
	if code, _, errOut := e.run("ana@203.0.113.9:2222\n", "remove-server", "ana@203.0.113.9:2222"); code != 0 {
		t.Errorf("remove: %s", errOut)
	}
	if code, out, _ := e.run("", "add-server", "nowhere"); code != 0 || !strings.Contains(out, "It is not in ~/.ssh/config") {
		t.Errorf("add-server nowhere: %s", out)
	}
	if code, _, errOut := e.run("nowhere\n", "remove-server", "nowhere"); code != 0 {
		t.Errorf("remove: %s", errOut)
	}
	e.inter = false
	e.notified = nil

	if code, _, errOut := e.run("", "remove-server", "db"); code != ExitError || !strings.Contains(errOut, "needs you at a terminal") {
		t.Errorf("non-interactive removal: exit %d, %s", code, errOut)
	}
	e.inter = true
	if code, _, _ := e.run("web\n", "remove-server", "db"); code != ExitError {
		t.Error("wrong confirmation accepted")
	}
	if code, _, errOut := e.run("db\n", "remove-server", "db"); code != 0 {
		t.Fatalf("confirmed removal: %s", errOut)
	}
	if got, _ := config.Load(e.st); len(got.Servers) != 1 || got.Servers[0].Alias != "web-01" {
		t.Errorf("after removal: %+v", got.Servers)
	}
	if len(e.notified) != 1 || e.notified[0] != "Stopped reading the server db" {
		t.Errorf("notifications: %q", e.notified)
	}
	var keys []string
	for _, l := range e.lines(t) {
		keys = append(keys, l.Key)
	}
	if strings.Join(keys, " ") != strings.TrimSpace(strings.Repeat("servers ", 11)) {
		t.Errorf("logged keys: %q", keys)
	}
}

// Marking test data hides findings, malicious ones too: it needs someone at
// a terminal who types the folder's name, and is logged and notified.
// Unmarking shows them again, so it needs nothing.
func TestConfigTestData(t *testing.T) {
	e := newConfigEnv(t)
	repos, _ := filepath.EvalSymlinks(t.TempDir())
	corpus := filepath.Join(repos, "app", "testdata", "corpus")
	os.MkdirAll(corpus, 0o700)
	if code, _, errOut := e.run("", "add-folder", repos); code != 0 {
		t.Fatal(errOut)
	}
	if code, _, errOut := e.run("", "add-test-data", corpus); code != ExitError || !strings.Contains(errOut, "needs you at a terminal") {
		t.Errorf("non-interactive: exit %d, %s", code, errOut)
	}
	e.inter = true
	if code, _, errOut := e.run("testdata\n", "add-test-data", corpus); code != ExitError || !strings.Contains(errOut, "not confirmed") {
		t.Errorf("wrong name: exit %d, %s", code, errOut)
	}
	if code, _, errOut := e.run("x\n", "add-test-data", repos); code != ExitError || !strings.Contains(errOut, "is a watched folder") {
		t.Errorf("the watched folder itself: exit %d, %s", code, errOut)
	}
	if code, _, errOut := e.run("tmp\n", "add-test-data", os.TempDir()); code != ExitError || !strings.Contains(errOut, "not inside your home folder or a watched folder") {
		t.Errorf("outside: exit %d, %s", code, errOut)
	}
	if got, _ := config.Load(e.st); len(got.TestData) != 0 {
		t.Fatal("a refused mark changed the config")
	}
	if code, _, errOut := e.run("corpus\n", "add-test-data", corpus); code != 0 {
		t.Fatalf("confirmed: %s", errOut)
	}
	if got, _ := config.Load(e.st); len(got.TestData) != 1 || got.TestData[0] != corpus {
		t.Errorf("saved: %+v", got.TestData)
	}
	if code, _, errOut := e.run("corpus\n", "add-test-data", filepath.Join(corpus)); code != ExitError || !strings.Contains(errOut, "already marked") {
		t.Errorf("twice: exit %d, %s", code, errOut)
	}
	if len(e.notified) != 1 || !strings.Contains(e.notified[0], corpus) {
		t.Errorf("notifications: %q", e.notified)
	}
	_, text, _ := e.run("")
	if !strings.Contains(strings.Join(strings.Fields(text), ""), "Testdata(theirfindingsdonotmovetheicon):"+corpus) {
		t.Errorf("readable output:\n%s", text)
	}
	e.inter = false
	if code, _, errOut := e.run("", "remove-test-data", corpus); code != 0 {
		t.Fatalf("remove: %s", errOut)
	}
	if got, _ := config.Load(e.st); len(got.TestData) != 0 {
		t.Error("still marked")
	}
	var keys []string
	for _, l := range e.lines(t) {
		keys = append(keys, l.Key)
	}
	if strings.Join(keys, " ") != "watched_folders test_data test_data" {
		t.Errorf("logged keys: %q", keys)
	}
}

// Excluding a folder hides repos: the user at a terminal or the app.
func TestConfigExclude(t *testing.T) {
	e := newConfigEnv(t)
	home, _ := filepath.EvalSymlinks(t.TempDir())
	big := filepath.Join(home, "datasets")
	os.MkdirAll(big, 0o755)
	t.Setenv("HOME", home)
	if code, _, errOut := e.run("", "add-exclude", big); code != ExitError || !strings.Contains(errOut, "needs you at a terminal, or the HeedGuard app") {
		t.Fatalf("script: %d %s", code, errOut)
	}
	e.inter = true
	if code, _, errOut := e.run("data\n", "add-exclude", big); code != ExitError || !strings.Contains(errOut, "not confirmed") {
		t.Fatalf("wrong name: %d %s", code, errOut)
	}
	if code, _, errOut := e.run("datasets\n", "add-exclude", big); code != ExitOK {
		t.Fatalf("terminal: %d %s", code, errOut)
	}
	if code, _, _ := e.run("", "remove-exclude", big); code != ExitOK {
		t.Fatal("remove")
	}
	e.inter, e.app = false, true
	if code, _, errOut := e.run("", "add-exclude", big); code != ExitOK {
		t.Fatalf("app: %d %s", code, errOut)
	}
	c, _ := config.Load(e.st)
	if len(c.ExcludedFolders) != 1 || c.ExcludedFolders[0] != big {
		t.Errorf("%v", c.ExcludedFolders)
	}
	ls := e.lines(t)
	last := ls[len(ls)-1]
	if last.Key != "excluded_folders" || last.Origin.Via != "app" || len(e.notified) != 2 {
		t.Errorf("%+v %q", last, e.notified)
	}
	_, out, _ := e.run("")
	if !strings.Contains(out, "Excluded folders:") || !strings.Contains(out, "datasets") {
		t.Errorf("%s", out)
	}
}

// The app asks before removing a folder or a server, so the engine takes it
// without a terminal; from any other process it is refused. Marking
// test data stays at the terminal.
func TestConfigRemoveFromApp(t *testing.T) {
	e := newConfigEnv(t)
	repos, _ := filepath.EvalSymlinks(t.TempDir())
	corpus := filepath.Join(repos, "corpus")
	os.MkdirAll(corpus, 0o700)
	if code, _, errOut := e.run("", "add-folder", repos); code != ExitOK {
		t.Fatal(errOut)
	}
	c, _ := config.Load(e.st)
	if err := config.AddServer(&c, "db", nil, false); err != nil {
		t.Fatal(err)
	}
	if err := e.st.Lock(); err != nil {
		t.Fatal(err)
	}
	err := config.Save(e.st, c)
	e.st.Unlock()
	if err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{{"remove-folder", repos}, {"remove-server", "db"}} {
		if code, _, errOut := e.run("", args...); code != ExitError || !strings.Contains(errOut, "needs you at a terminal, or the HeedGuard app") {
			t.Errorf("%q from a script: exit %d, %s", args, code, errOut)
		}
	}
	e.app = true
	if code, _, errOut := e.run("", "add-test-data", corpus); code != ExitError || !strings.Contains(errOut, "needs you at a terminal") {
		t.Errorf("test data from the app: exit %d, %s", code, errOut)
	}
	for _, c := range []struct{ cmd, arg, key string }{
		{"remove-folder", repos, "watched_folders"}, {"remove-server", "db", "servers"},
	} {
		e.notified = nil
		if code, _, errOut := e.run("", c.cmd, c.arg); code != ExitOK {
			t.Fatalf("%s from the app: exit %d, %s", c.cmd, code, errOut)
		}
		if len(e.notified) != 1 || !strings.Contains(e.notified[0], c.arg) {
			t.Errorf("%s: notifications %q", c.cmd, e.notified)
		}
		ls := e.lines(t)
		if last := ls[len(ls)-1]; last.Type != "config" || last.Key != c.key || last.Origin.Via != "app" {
			t.Errorf("%s: logged %+v", c.cmd, last)
		}
	}
	if got, _ := config.Load(e.st); len(got.WatchedFolders) != 0 || len(got.Servers) != 0 {
		t.Errorf("left: %+v", got)
	}
}

// ssh-hosts suggests aliases and says where one connects, for the app's "Add
// server": it saves and logs nothing.
func TestConfigSSHHosts(t *testing.T) {
	e := newConfigEnv(t)
	oldHost, oldAliases := resolveHost, sshAliases
	t.Cleanup(func() { resolveHost, sshAliases = oldHost, oldAliases })
	sshAliases = func() []string { return []string{"db", "web-01"} }
	resolveHost = func(alias string) (sshconf.Host, error) {
		if _, err := sshconf.ParseDestination(alias); err != nil {
			return sshconf.Host{}, err
		}
		if alias != "web-01" {
			return sshconf.Host{Alias: alias, HostName: alias, NotConfigured: true}, nil
		}
		return sshconf.Host{Alias: alias, HostName: "203.0.113.7", User: "deploy", Port: "2222", ProxyJump: "bastion", Prompts: []string{"it asks"}}, nil
	}
	doc := func(args ...string) contract.SSHHosts {
		t.Helper()
		code, out, errOut := e.run("", append([]string{"ssh-hosts"}, args...)...)
		if code != ExitOK {
			t.Fatalf("%q: exit %d\n%s", args, code, errOut)
		}
		if _, err := contract.CheckHeader([]byte(out), contract.KindSSHHosts); err != nil {
			t.Fatal(err)
		}
		var d contract.SSHHosts
		if err := json.Unmarshal([]byte(out), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := doc("--json"); strings.Join(d.Aliases, " ") != "db web-01" || d.Host != nil {
		t.Errorf("list: %+v", d)
	}
	d := doc("web-01", "--json")
	if d.Host == nil || d.Host.HostName != "203.0.113.7" || d.Host.User != "deploy" || d.Host.Port != "2222" || d.Host.Via != "ProxyJump bastion" || len(d.Host.Prompts) != 1 {
		t.Errorf("host: %+v", d.Host)
	}
	if d.Host.NotConfigured {
		t.Error("web-01 is configured")
	}
	if d := doc("nowhere", "--json"); d.Host == nil || !d.Host.NotConfigured {
		t.Errorf("not configured: %+v", d.Host)
	}
	if _, out, _ := e.run("", "ssh-hosts"); out != "db\nweb-01\n" {
		t.Errorf("readable list: %q", out)
	}
	if _, out, _ := e.run("", "ssh-hosts", "web-01"); !strings.Contains(out, "web-01 connects to deploy@203.0.113.7:2222") || !strings.Contains(out, "it asks") {
		t.Errorf("readable host: %q", out)
	}
	for _, bad := range [][]string{{"ssh-hosts", "-x"}, {"ssh-hosts", "ana@", "--json"}, {"ssh-hosts", "a", "b"}} {
		if code, _, _ := e.run("", bad...); code != ExitError {
			t.Errorf("%q accepted", bad)
		}
	}
	if c, _ := config.Load(e.st); len(c.Servers) != 0 {
		t.Errorf("ssh-hosts saved %+v", c.Servers)
	}
	if raw, err := e.st.ReadActivity("2026-12-11"); err == nil {
		t.Errorf("ssh-hosts logged %s", raw)
	}
}

// Someone at a terminal is told before the shell's history is read, once.
// Turned off, what the findings took from it goes at once.
func TestConfigShellHistory(t *testing.T) {
	e := newConfigEnv(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	setting := func() *bool {
		c, err := config.Load(e.st)
		if err != nil {
			t.Fatal(err)
		}
		return c.Checks.ShellHistory
	}
	tell := func() string {
		var errOut bytes.Buffer
		tellShellHistory(e.st, &errOut)
		return errOut.String()
	}
	if tell() != "" || setting() != nil {
		t.Error("told without a terminal")
	}
	e.inter, e.app = true, true
	if tell() != "" || setting() != nil {
		t.Error("told to the app")
	}
	e.app = false
	if s := tell(); !strings.Contains(strings.Join(strings.Fields(s), " "), "heedguard config set checks.shell_history false") || setting() == nil || !*setting() {
		t.Errorf("told: %q, %v", s, setting())
	}
	if s := tell(); s != "" {
		t.Errorf("told twice: %q", s)
	}

	keg := filepath.Join(t.TempDir(), "virtualenv/1.0")
	os.MkdirAll(filepath.Join(keg, "bin"), 0o755)
	os.WriteFile(filepath.Join(keg, "bin/virtualenv"), nil, 0o755)
	used := clock().AddDate(0, 0, -200)
	os.WriteFile(filepath.Join(home, ".zsh_history"), fmt.Appendf(nil, ": %d:0;virtualenv --token hunter2\n", used.Unix()), 0o600)
	doc := &contract.Findings{Header: contract.Header{Kind: contract.KindFindings, SchemaVersion: contract.Versions[contract.KindFindings]},
		Findings: []contract.Finding{{ID: "F-1", Locations: []contract.Location{{Machine: "local", Path: filepath.Join(keg, "INSTALL_RECEIPT.json"),
			Unneeded: fix.RemoveFormula("virtualenv", "", nil)}}}}}
	if err := e.st.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := findings.Write(e.st, doc); err != nil {
		t.Fatal(err)
	}
	e.st.Unlock()
	for _, value := range []string{"true", "false"} {
		want := value == "true"
		if code, _, errOut := e.run("", "set", "checks.shell_history", value); code != 0 {
			t.Fatal(errOut)
		}
		b, _ := os.ReadFile(filepath.Join(e.st.Paths.Data, store.FindingsFile))
		if strings.Contains(string(b), used.Format("2006-01-02")) != want || strings.Contains(string(b), "hunter2") {
			t.Errorf("%s: %s", value, b)
		}
	}
	// No line of the activity log has anything of it.
	b, _ := json.Marshal(e.lines(t))
	if strings.Contains(string(b), "virtualenv") || strings.Contains(string(b), "hunter2") {
		t.Errorf("logged: %s", b)
	}
	if code, _, _ := e.run("", "set", "checks.shell_history", "maybe"); code != ExitError {
		t.Error("a value that is not one was accepted")
	}
}
