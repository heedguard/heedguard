// Package config reads and changes config.json. Every change
// is checked here; the CLI only parses arguments and asks for confirmation.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/sshconf"
	"github.com/heedguard/heedguard/internal/store"
)

// Default is the configuration when config.json does not exist.
func Default() contract.Config {
	return contract.Config{
		Header:          contract.Header{Kind: contract.KindConfig, SchemaVersion: contract.Versions[contract.KindConfig]},
		WatchedFolders:  []contract.WatchedFolder{},
		ExcludedFolders: []string{},
		Servers:         []contract.Server{},
		Schedule:        contract.Schedule{AdvisoriesOnPower: "2h", AdvisoriesOnBattery: "6h", Scan: "24h", Watch: true},
		SendToClaude:    contract.SendToClaude{Target: "desktop"},
		Checks:          contract.Checks{AppVersions: true, AllCVEs: true, OwnVersion: true, RecentDays: 7},
	}
}

// homeDir is the user's home folder; a seam for the tests.
var homeDir = os.UserHomeDir

func init() {
	store.DefaultMigrations = append(store.DefaultMigrations, store.Migration{Kind: contract.KindConfig, From: 1, Run: migrateV1})
}

// migrateV1 brings a version 1 config.json to version 2: home is
// walked by default, so the watched folders inside it go; those outside,
// such as an external disk, stay. Their excluded names go with them.
func migrateV1(data []byte) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	home, err := homeDir()
	if err != nil {
		return nil, err
	}
	var folders []contract.WatchedFolder
	if raw, ok := doc["watched_folders"]; ok {
		if err := json.Unmarshal(raw, &folders); err != nil {
			return nil, err
		}
	}
	kept := []contract.WatchedFolder{}
	for _, f := range folders {
		if !within(f.Path, home) {
			kept = append(kept, f)
		}
	}
	set := func(k string, v any) error {
		b, err := json.Marshal(v)
		doc[k] = b
		return err
	}
	if err := set("watched_folders", kept); err != nil {
		return nil, err
	}
	if err := set("excluded_folders", []string{}); err != nil {
		return nil, err
	}
	if err := set("schema_version", 2); err != nil {
		return nil, err
	}
	return json.MarshalIndent(doc, "", "  ")
}

// within reports whether p is dir or inside it.
func within(p, dir string) bool {
	p, dir = filepath.Clean(p), filepath.Clean(dir)
	return p == dir || strings.HasPrefix(p, dir+string(filepath.Separator))
}

// Load returns config.json, or the defaults when it does not exist. A
// version 1 file is migrated in memory; the next writer under the lock
// saves it (store.Migrate keeps the old one as config.json.v1.bak).
func Load(st *store.Store) (contract.Config, error) {
	c := Default()
	err := st.ReadJSON(store.ConfigFile, contract.KindConfig, &c)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil && strings.Contains(err.Error(), "needs migrating") {
		var data []byte
		if data, err = st.ReadFile(store.ConfigFile, contract.MaxSmallFile); err == nil {
			if data, err = migrateV1(data); err == nil {
				c = Default()
				err = json.Unmarshal(data, &c)
			}
		}
	}
	if err != nil {
		return c, err
	}
	if c.WatchedFolders == nil {
		c.WatchedFolders = []contract.WatchedFolder{}
	}
	if c.ExcludedFolders == nil {
		c.ExcludedFolders = []string{}
	}
	if c.Servers == nil {
		c.Servers = []contract.Server{}
	}
	return c, nil
}

// Save writes config.json. The caller holds the lock.
func Save(st *store.Store, c contract.Config) error {
	c.Header = contract.Header{Kind: contract.KindConfig, SchemaVersion: contract.Versions[contract.KindConfig]}
	return st.WriteJSON(store.ConfigFile, c)
}

// MaxFolders bounds the watched folders.
const MaxFolders = 100

// AddFolder adds a folder outside home to walk too: an absolute, existing
// folder, given once, not inside one already watched. Home is walked by
// default.
func AddFolder(c *contract.Config, path string, exclude []string) error {
	p, err := cleanFolder(path)
	if err != nil {
		return err
	}
	if home, err := homeDir(); err == nil && within(p, home) {
		return fmt.Errorf("%s is in your home folder, which is scanned already", p)
	}
	for _, e := range exclude {
		if e == "" || e == "." || e == ".." || strings.ContainsAny(e, "/\x00") || !printable(e) || len(e) > 255 {
			return fmt.Errorf("exclude %q: a folder name, without slashes", e)
		}
	}
	for _, f := range c.WatchedFolders {
		if f.Path == p {
			return fmt.Errorf("%s is already watched", p)
		}
		if strings.HasPrefix(p, f.Path+string(filepath.Separator)) {
			return fmt.Errorf("%s is inside %s, which is already watched", p, f.Path)
		}
	}
	if len(c.WatchedFolders) >= MaxFolders {
		return fmt.Errorf("at most %d watched folders", MaxFolders)
	}
	c.WatchedFolders = append(c.WatchedFolders, contract.WatchedFolder{Path: p, Exclude: slices.Compact(slices.Sorted(slices.Values(exclude)))})
	slices.SortFunc(c.WatchedFolders, func(a, b contract.WatchedFolder) int { return strings.Compare(a.Path, b.Path) })
	return nil
}

// RemoveFolder removes a watched folder. The path need not exist any more.
func RemoveFolder(c *contract.Config, path string) error {
	p := path
	if abs, err := filepath.Abs(path); err == nil {
		p = abs
	}
	i := slices.IndexFunc(c.WatchedFolders, func(f contract.WatchedFolder) bool { return f.Path == filepath.Clean(p) })
	if i < 0 {
		return fmt.Errorf("%s is not watched", p)
	}
	c.WatchedFolders = slices.Delete(c.WatchedFolders, i, i+1)
	return nil
}

func cleanFolder(path string) (string, error) {
	if !printable(path) {
		return "", fmt.Errorf("folder %q has control characters", path)
	}
	p, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	fi, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s is not a folder", p)
	}
	if p == "/" {
		return "", errors.New("the whole disk cannot be watched: pick the folders with repos")
	}
	return p, nil
}

// MaxTestData bounds the marked test-data folders.
const MaxTestData = 100

// AddTestData marks a folder as test data: an existing folder inside
// a watched one, given once. Its lockfiles' findings, malicious and KEV
// ones too, stop moving the icon, so the command asks for the user at a
// terminal (cli).
func AddTestData(c *contract.Config, path string) error {
	p, err := cleanFolder(path)
	if err != nil {
		return err
	}
	home, _ := homeDir()
	inside := home != "" && within(p, home) && p != filepath.Clean(home)
	for _, f := range c.WatchedFolders {
		if p == f.Path {
			return fmt.Errorf("%s is a watched folder: mark the test folders inside it", p)
		}
		inside = inside || strings.HasPrefix(p, f.Path+string(filepath.Separator))
	}
	if !inside {
		return fmt.Errorf("%s is not inside your home folder or a watched folder", p)
	}
	for _, t := range c.TestData {
		if p == t || strings.HasPrefix(p, t+string(filepath.Separator)) {
			return fmt.Errorf("%s is already marked as test data", p)
		}
	}
	if len(c.TestData) >= MaxTestData {
		return fmt.Errorf("at most %d test-data folders", MaxTestData)
	}
	// A marked folder inside the new one is now covered by it.
	c.TestData = slices.DeleteFunc(c.TestData, func(t string) bool { return strings.HasPrefix(t, p+string(filepath.Separator)) })
	c.TestData = append(c.TestData, p)
	slices.Sort(c.TestData)
	return nil
}

// RemoveTestData unmarks a folder. The path need not exist any more.
func RemoveTestData(c *contract.Config, path string) error {
	p := path
	if abs, err := filepath.Abs(path); err == nil {
		p = filepath.Clean(abs)
	}
	i := slices.Index(c.TestData, p)
	if i < 0 {
		return fmt.Errorf("%s is not marked as test data", p)
	}
	c.TestData = slices.Delete(c.TestData, i, i+1)
	return nil
}

// MaxExcluded bounds the excluded folders.
const MaxExcluded = 100

// AddExcluded stops walking a folder: an existing folder inside home or a
// watched one, given once. It hides repos, so the command asks for the
// user.
func AddExcluded(c *contract.Config, path string) error {
	p, err := cleanFolder(path)
	if err != nil {
		return err
	}
	home, _ := homeDir()
	if home != "" && p == filepath.Clean(home) {
		return errors.New("the home folder itself cannot be excluded: exclude the folders inside it")
	}
	inside := home != "" && within(p, home)
	for _, f := range c.WatchedFolders {
		inside = inside || within(p, f.Path)
	}
	if !inside {
		return fmt.Errorf("%s is not inside your home folder or a watched folder", p)
	}
	for _, e := range c.ExcludedFolders {
		if within(p, e) {
			return fmt.Errorf("%s is already excluded", p)
		}
	}
	if len(c.ExcludedFolders) >= MaxExcluded {
		return fmt.Errorf("at most %d excluded folders", MaxExcluded)
	}
	// An excluded folder inside the new one is now covered by it.
	c.ExcludedFolders = slices.DeleteFunc(c.ExcludedFolders, func(e string) bool { return within(e, p) })
	c.ExcludedFolders = append(c.ExcludedFolders, p)
	slices.Sort(c.ExcludedFolders)
	return nil
}

// RemoveExcluded walks a folder again. The path need not exist any more.
func RemoveExcluded(c *contract.Config, path string) error {
	p := path
	if abs, err := filepath.Abs(path); err == nil {
		p = filepath.Clean(abs)
	}
	i := slices.Index(c.ExcludedFolders, p)
	if i < 0 {
		return fmt.Errorf("%s is not excluded", p)
	}
	c.ExcludedFolders = slices.Delete(c.ExcludedFolders, i, i+1)
	return nil
}

// MaxServers and MaxDeployPaths bound what config.json may name.
const (
	MaxServers     = 50
	MaxDeployPaths = 16
)

// deployRE is the strict format of a deploy path: it is run in
// the server's shell, so beyond being quoted it may only hold plain path
// characters.
var deployRE = regexp.MustCompile(`^(/[A-Za-z0-9._@+-]+)+/?$`)

// AddServer adds a server read without an agent: an alias of the SSH
// configuration or [user@]server[:port]. Deploy paths are checked here, though they
// are not read yet. allowPrompts lets scheduled scans read it even if connecting may ask for approval.
func AddServer(c *contract.Config, alias string, deploy []string, allowPrompts bool) error {
	if _, err := sshconf.ParseDestination(alias); err != nil {
		return err
	}
	if alias == "local" {
		return errors.New("“local” is how HeedGuard names this Mac; write it as user@local")
	}
	if slices.ContainsFunc(c.Servers, func(s contract.Server) bool { return s.Alias == alias }) {
		return fmt.Errorf("%s is already a server", alias)
	}
	if len(c.Servers) >= MaxServers {
		return fmt.Errorf("at most %d servers", MaxServers)
	}
	if len(deploy) > MaxDeployPaths {
		return fmt.Errorf("at most %d deploy paths per server", MaxDeployPaths)
	}
	var paths []string
	for _, d := range deploy {
		if len(d) > 1024 || !deployRE.MatchString(d) || slices.Contains(strings.Split(d, "/"), "..") || slices.Contains(strings.Split(d, "/"), ".") {
			return fmt.Errorf("deploy path %q: an absolute path of letters, digits, dots, dashes, underscores, @ and +", d)
		}
		paths = append(paths, strings.TrimSuffix(d, "/"))
	}
	c.Servers = append(c.Servers, contract.Server{Alias: alias, Mode: "agentless", DeployPaths: slices.Compact(slices.Sorted(slices.Values(paths))), AllowPrompts: allowPrompts})
	slices.SortFunc(c.Servers, func(a, b contract.Server) int { return strings.Compare(a.Alias, b.Alias) })
	return nil
}

// RemoveServer removes a server by its alias.
func RemoveServer(c *contract.Config, alias string) error {
	i := slices.IndexFunc(c.Servers, func(s contract.Server) bool { return s.Alias == alias })
	if i < 0 {
		return fmt.Errorf("%q is not a server", alias)
	}
	c.Servers = slices.Delete(c.Servers, i, i+1)
	return nil
}

// MaxRecentDays bounds checks.recent_days.
const MaxRecentDays = 30

// Keys are the settings Set changes, with what each accepts.
var Keys = map[string]string{
	"schedule.advisories_on_power":   "a duration from 15m to 24h",
	"schedule.advisories_on_battery": "a duration from 15m to 24h",
	"schedule.scan":                  "a duration from 1h to 168h",
	"schedule.watch":                 "true or false",
	"triage.enabled":                 "true or false",
	"triage.model":                   "a Claude model ID",
	"triage.daily_cap":               "a number from 0 to 1000",
	"send_to_claude.target":          "desktop or off",
	"checks.app_versions":            "true or false",
	"checks.all_cves":                "true or false",
	"checks.own_version":             "true or false",
	"checks.recent_days":             "a number of days from 0 (off) to 30",
	"checks.shell_history":           "true or false",
}

// Set changes one setting.
func Set(c *contract.Config, key, value string) error {
	dur := func(min, max time.Duration) (string, error) {
		d, err := time.ParseDuration(value)
		if err != nil || d < min || d > max {
			return "", fmt.Errorf("%s: %s", key, Keys[key])
		}
		return d.String(), nil
	}
	setDur := func(field *string, min, max time.Duration) error {
		v, err := dur(min, max)
		if err == nil {
			*field = v
		}
		return err
	}
	switch key {
	case "schedule.advisories_on_power":
		return setDur(&c.Schedule.AdvisoriesOnPower, 15*time.Minute, 24*time.Hour)
	case "schedule.advisories_on_battery":
		return setDur(&c.Schedule.AdvisoriesOnBattery, 15*time.Minute, 24*time.Hour)
	case "schedule.scan":
		return setDur(&c.Schedule.Scan, time.Hour, 168*time.Hour)
	case "schedule.watch":
		b, perr := strconv.ParseBool(value)
		if perr != nil {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.Schedule.Watch = b
	case "triage.enabled":
		b, perr := strconv.ParseBool(value)
		if perr != nil {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.Triage.Enabled = b
	case "triage.model":
		if !strings.HasPrefix(value, "claude-") || len(value) > 64 || strings.IndexFunc(value, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.')
		}) >= 0 {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.Triage.Model = value
	case "triage.daily_cap":
		n, perr := strconv.Atoi(value)
		if perr != nil || n < 0 || n > 1000 {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.Triage.DailyCap = n
	case "checks.app_versions":
		b, perr := strconv.ParseBool(value)
		if perr != nil {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.Checks.AppVersions = b
	case "checks.all_cves":
		b, perr := strconv.ParseBool(value)
		if perr != nil {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.Checks.AllCVEs = b
	case "checks.own_version":
		b, perr := strconv.ParseBool(value)
		if perr != nil {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.Checks.OwnVersion = b
	case "checks.recent_days":
		n, perr := strconv.Atoi(value)
		if perr != nil || n < 0 || n > MaxRecentDays {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.Checks.RecentDays = n
	case "checks.shell_history":
		b, perr := strconv.ParseBool(value)
		if perr != nil {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.Checks.ShellHistory = &b
	case "send_to_claude.target":
		if !slices.Contains([]string{"desktop", "off"}, value) {
			return fmt.Errorf("%s: %s", key, Keys[key])
		}
		c.SendToClaude.Target = value
	default:
		return fmt.Errorf("unknown setting %q", key)
	}
	return nil
}

func printable(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}
