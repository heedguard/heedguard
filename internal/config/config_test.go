package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

func TestAddFolder(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	repos := filepath.Join(dir, "repos")
	os.MkdirAll(filepath.Join(repos, "inner"), 0o700)
	os.WriteFile(filepath.Join(dir, "file"), nil, 0o600)
	os.Symlink(repos, filepath.Join(dir, "link"))

	c := Default()
	if err := AddFolder(&c, filepath.Join(dir, "link"), []string{"vendor", "node_modules", "vendor"}); err != nil {
		t.Fatal(err)
	}
	if got := c.WatchedFolders; len(got) != 1 || got[0].Path != repos || strings.Join(got[0].Exclude, ",") != "node_modules,vendor" {
		t.Errorf("a symlink is stored as its target, excludes sorted once: %+v", got)
	}
	bad := []struct {
		path    string
		exclude []string
		want    string
	}{
		{repos, nil, "already watched"},
		{filepath.Join(repos, "inner"), nil, "inside"},
		{filepath.Join(dir, "missing"), nil, "no such file"},
		{filepath.Join(dir, "file"), nil, "not a folder"},
		{"/", nil, "whole disk"},
		{dir + "/x\x1b[2J", nil, "control characters"},
		{dir, []string{"a/b"}, "without slashes"},
		{dir, []string{".."}, "without slashes"},
	}
	for _, b := range bad {
		before := len(c.WatchedFolders)
		err := AddFolder(&c, b.path, b.exclude)
		if err == nil || !strings.Contains(err.Error(), b.want) {
			t.Errorf("AddFolder(%q, %q) = %v, want %q", b.path, b.exclude, err, b.want)
		}
		if len(c.WatchedFolders) != before {
			t.Errorf("AddFolder(%q) changed the list on error", b.path)
		}
	}
	if err := RemoveFolder(&c, filepath.Join(dir, "gone")); err == nil {
		t.Error("removing a folder not watched should fail")
	}
	if err := RemoveFolder(&c, repos); err != nil || len(c.WatchedFolders) != 0 {
		t.Errorf("RemoveFolder: %v, %+v", err, c.WatchedFolders)
	}
}

func TestSet(t *testing.T) {
	good := []struct{ key, value, check string }{
		{"schedule.advisories_on_power", "90m", "1h30m0s"},
		{"schedule.advisories_on_battery", "24h", "24h0m0s"},
		{"schedule.scan", "168h", "168h0m0s"},
		{"schedule.watch", "false", "false"},
		{"triage.enabled", "true", "true"},
		{"triage.model", "claude-haiku-5-5", "claude-haiku-5-5"},
		{"triage.daily_cap", "50", "50"},
		{"send_to_claude.target", "off", "off"},
	}
	c := Default()
	for _, g := range good {
		if err := Set(&c, g.key, g.value); err != nil {
			t.Errorf("Set(%s, %s): %v", g.key, g.value, err)
		}
	}
	if c.Schedule.AdvisoriesOnPower != "1h30m0s" || c.Schedule.Scan != "168h0m0s" || !c.Triage.Enabled || c.Triage.DailyCap != 50 || c.SendToClaude.Target != "off" {
		t.Errorf("settings not applied: %+v", c)
	}
	bad := [][2]string{
		{"schedule.advisories_on_power", "1m"},
		{"schedule.advisories_on_power", "25h"},
		{"schedule.scan", "30m"},
		{"schedule.scan", "every day"},
		{"schedule.watch", "sometimes"},
		{"triage.enabled", "yes please"},
		{"triage.model", "gpt-5"},
		{"triage.model", "claude-$(rm -rf ~)"},
		{"triage.daily_cap", "-1"},
		{"send_to_claude.target", "email"},
		// The terminal is no longer a target; an old file may still say it.
		{"send_to_claude.target", "cli"},
		{"servers", "x"},
	}
	for _, b := range bad {
		before := c
		if err := Set(&c, b[0], b[1]); err == nil {
			t.Errorf("Set(%s, %q) accepted", b[0], b[1])
		}
		if c.Schedule != before.Schedule || c.Triage != before.Triage || c.SendToClaude != before.SendToClaude {
			t.Errorf("Set(%s, %q) changed the config on error", b[0], b[1])
		}
	}
}

func TestLoadSave(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "cfg"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Load(st)
	if err != nil || c.Schedule.Scan != "24h" || c.WatchedFolders == nil {
		t.Fatalf("defaults: %+v, %v", c, err)
	}
	c.WatchedFolders = append(c.WatchedFolders, contract.WatchedFolder{Path: dir})
	st.Lock()
	if err := Save(st, c); err != nil {
		t.Fatal(err)
	}
	st.Unlock()
	got, err := Load(st)
	if err != nil || len(got.WatchedFolders) != 1 || got.Kind != contract.KindConfig {
		t.Errorf("round trip: %+v, %v", got, err)
	}
	b, err := os.ReadFile("../../testdata/contract/config-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "cfg", store.ConfigFile), b, 0o600)
	if _, err := Load(st); err != nil {
		t.Errorf("the contract example does not load: %v", err)
	}
}

// The app version check is on by default and in a config.json written
// before it existed; Set turns it off.
func TestAppVersions(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "cfg"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "cfg"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := `{"kind":"config","schema_version":1,"watched_folders":[],"servers":[],"schedule":{"scan":"24h"},"triage":{"enabled":false},"send_to_claude":{"target":"cli"}}`
	if err := os.WriteFile(filepath.Join(dir, "cfg", store.ConfigFile), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(st)
	if err != nil || !c.Checks.AppVersions || c.SendToClaude.Target != "cli" {
		t.Fatalf("old file: %+v %v", c, err)
	}
	if err := Set(&c, "checks.app_versions", "false"); err != nil || c.Checks.AppVersions {
		t.Errorf("set false: %v %v", err, c.Checks.AppVersions)
	}
	if err := Set(&c, "checks.app_versions", "maybe"); err == nil {
		t.Error("maybe accepted")
	}
}

func TestServers(t *testing.T) {
	var c contract.Config
	if err := AddServer(&c, "web-01", []string{"/srv/www/", "/srv/api", "/srv/www"}, false); err != nil {
		t.Fatal(err)
	}
	if err := AddServer(&c, "db", nil, true); err != nil {
		t.Fatal(err)
	}
	if len(c.Servers) != 2 || c.Servers[0].Alias != "db" || c.Servers[1].Mode != "agentless" ||
		!c.Servers[0].AllowPrompts || c.Servers[1].AllowPrompts ||
		strings.Join(c.Servers[1].DeployPaths, " ") != "/srv/api /srv/www" {
		t.Fatalf("servers: %+v", c.Servers)
	}
	if err := AddServer(&c, "web-01", nil, false); err == nil {
		t.Error("duplicate accepted")
	}
	for _, bad := range []string{"srv", "/srv/../etc", "/srv/./x", "/srv//x", "/srv/$(id)", "/srv/a b", "/srv/'x'", "/srv/x;y", "/srv/\nx", "/"} {
		if err := AddServer(&c, "other", []string{bad}, false); err == nil {
			t.Errorf("deploy path %q accepted", bad)
		}
	}
	if err := AddServer(&c, "-oProxyCommand=x", nil, false); err == nil {
		t.Error("dash alias accepted")
	}
	if err := RemoveServer(&c, "db"); err != nil || len(c.Servers) != 1 {
		t.Errorf("remove: %v %+v", err, c.Servers)
	}
	if err := RemoveServer(&c, "db"); err == nil {
		t.Error("removed twice")
	}
}

// A version 1 config.json keeps only the watched folders outside home:
// in memory on Load, on disk with a backup through store.Migrate.
func TestMigrateV1(t *testing.T) {
	dir := t.TempDir()
	old := homeDir
	homeDir = func() (string, error) { return "/Users/ana", nil }
	t.Cleanup(func() { homeDir = old })
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "cfg"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(dir, "cfg"), 0o700)
	v1 := `{"kind":"config","schema_version":1,"watched_folders":[{"path":"/Users/ana"},{"path":"/Users/ana/code","exclude":["x"]},{"path":"/Users/anabel/code"},{"path":"/Volumes/Datos/code","exclude":["fixtures"]}],"servers":[{"alias":"web-01","mode":"agentless"}],"schedule":{"scan":"24h"},"triage":{"enabled":false},"send_to_claude":{"target":"cli"},"test_data":["/Users/ana/code/fixtures"]}`
	cfg := filepath.Join(dir, "cfg", store.ConfigFile)
	os.WriteFile(cfg, []byte(v1), 0o600)
	c, err := Load(st)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, f := range c.WatchedFolders {
		paths = append(paths, f.Path)
	}
	if !slices.Equal(paths, []string{"/Users/anabel/code", "/Volumes/Datos/code"}) || c.WatchedFolders[1].Exclude[0] != "fixtures" {
		t.Errorf("watched %v", c.WatchedFolders)
	}
	if c.ExcludedFolders == nil || len(c.Servers) != 1 || c.SendToClaude.Target != "cli" || c.TestData[0] != "/Users/ana/code/fixtures" || c.SchemaVersion != 2 {
		t.Errorf("rest %+v", c)
	}
	st.Lock()
	defer st.Unlock()
	if ok, err := st.Migrate(store.ConfigFile, contract.KindConfig); !ok || err != nil {
		t.Fatalf("migrate %v %v", ok, err)
	}
	if b, _ := os.ReadFile(cfg + ".v1.bak"); string(b) != v1 {
		t.Errorf("backup %q", b)
	}
	var onDisk contract.Config
	if err := st.ReadJSON(store.ConfigFile, contract.KindConfig, &onDisk); err != nil || len(onDisk.WatchedFolders) != 2 {
		t.Errorf("on disk %+v %v", onDisk, err)
	}
}

func TestExcludedAndExtraFolders(t *testing.T) {
	home, _ := filepath.EvalSymlinks(t.TempDir())
	outside, _ := filepath.EvalSymlinks(t.TempDir())
	old := homeDir
	homeDir = func() (string, error) { return home, nil }
	t.Cleanup(func() { homeDir = old })
	for _, d := range []string{"Downloads/big/inner", "code"} {
		os.MkdirAll(filepath.Join(home, d), 0o755)
	}
	os.MkdirAll(filepath.Join(outside, "sub"), 0o755)
	c := Default()
	if err := AddFolder(&c, filepath.Join(home, "code"), nil); err == nil || !strings.Contains(err.Error(), "scanned already") {
		t.Errorf("folder in home: %v", err)
	}
	if err := AddFolder(&c, outside, nil); err != nil {
		t.Fatal(err)
	}
	if err := AddExcluded(&c, home); err == nil {
		t.Error("home excluded")
	}
	if err := AddExcluded(&c, "/tmp"); err == nil {
		t.Error("a folder outside home and the watched ones excluded")
	}
	if err := AddExcluded(&c, filepath.Join(home, "Downloads/big/inner")); err != nil {
		t.Fatal(err)
	}
	if err := AddExcluded(&c, filepath.Join(home, "Downloads/big")); err != nil {
		t.Fatal(err)
	}
	if err := AddExcluded(&c, filepath.Join(outside, "sub")); err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(home, "Downloads/big"), filepath.Join(outside, "sub")}
	slices.Sort(want)
	if !slices.Equal(c.ExcludedFolders, want) {
		t.Errorf("excluded %v", c.ExcludedFolders)
	}
	if err := AddExcluded(&c, filepath.Join(home, "Downloads/big/inner")); err == nil {
		t.Error("inside an excluded one")
	}
	if err := RemoveExcluded(&c, filepath.Join(home, "Downloads/big")); err != nil || len(c.ExcludedFolders) != 1 {
		t.Errorf("remove %v %v", err, c.ExcludedFolders)
	}
	if err := AddTestData(&c, filepath.Join(home, "code")); err != nil {
		t.Errorf("test data in home: %v", err)
	}
}
