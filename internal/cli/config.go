package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/sshconf"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/wrap"
)

// confirmInput is where a removal's confirmation is read from; a seam for
// the tests.
var confirmInput io.Reader = os.Stdin

const configUsage = `usage:
  heedguard config [--json]
  heedguard config add-folder PATH [--exclude NAME,NAME]   (outside home)
  heedguard config remove-folder PATH
  heedguard config add-exclude PATH
  heedguard config remove-exclude PATH
  heedguard config add-test-data PATH
  heedguard config remove-test-data PATH
  heedguard config add-server SERVER [--deploy-path PATH,PATH] [--allow-prompts]
  heedguard config remove-server SERVER
  heedguard config ssh-hosts [SERVER] [--json]
  heedguard config set KEY VALUE

SERVER is an alias of ~/.ssh/config, or user@server or user@server:port.

Keys for set:
`

// configCmd reads and changes config.json. Every change is
// logged with its origin. Removing a watched folder or a server stops
// watching it, which a hostile process would want, so it needs the user at
// a terminal to type its name, or the app, which asks first.
func configCmd(args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprint(stderr, configUsage)
		keys := make([]string, 0, len(config.Keys))
		for k := range config.Keys {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(stderr, "  %-31s %s\n", k, config.Keys[k])
		}
		return ExitError
	}
	fail := func(err error) int {
		if errors.Is(err, store.ErrBusy) {
			fmt.Fprintln(stderr, "heedguard config: another HeedGuard run is in progress; try again in a minute")
		} else {
			fmt.Fprintln(stderr, "heedguard config:", err)
		}
		return ExitError
	}
	st, err := openStore()
	if err != nil {
		return fail(err)
	}

	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		fs := flag.NewFlagSet("config", flag.ContinueOnError)
		fs.SetOutput(stderr)
		asJSON := fs.Bool("json", false, "print config.json (the defaults when it does not exist)")
		if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
			return usage()
		}
		c, err := config.Load(st)
		if err != nil {
			return fail(err)
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			if err := enc.Encode(c); err != nil {
				return fail(err)
			}
			return ExitOK
		}
		printConfig(stdout, c)
		return ExitOK
	}

	if args[0] == "ssh-hosts" {
		return sshHosts(args[1:], stdout, stderr, usage, fail)
	}

	var key, saved string
	var change func(*contract.Config) error
	switch args[0] {
	case "add-folder":
		fs := flag.NewFlagSet("add-folder", flag.ContinueOnError)
		fs.SetOutput(stderr)
		exclude := fs.String("exclude", "", "folder names to skip, comma separated")
		path, rest := firstArg(args[1:])
		if err := fs.Parse(rest); err != nil || path == "" || fs.NArg() > 0 {
			return usage()
		}
		var ex []string
		if *exclude != "" {
			ex = strings.Split(*exclude, ",")
		}
		key = "watched_folders"
		change = func(c *contract.Config) error { return config.AddFolder(c, path, ex) }
	case "remove-folder":
		if len(args) != 2 {
			return usage()
		}
		path := args[1]
		key = "watched_folders"
		change = func(c *contract.Config) error {
			if err := config.RemoveFolder(c, path); err != nil {
				return err
			}
			return confirmed(stderr, true, "removing a watched folder", "HeedGuard will stop watching "+path+". Type the folder's name", lastName(path))
		}
	case "add-exclude":
		if len(args) != 2 {
			return usage()
		}
		path := args[1]
		key = "excluded_folders"
		change = func(c *contract.Config) error {
			if err := config.AddExcluded(c, path); err != nil {
				return err
			}
			// It hides repos.
			return confirmed(stderr, true, "excluding a folder", "HeedGuard will stop reading the lockfiles under "+path+". Type the folder's name", lastName(path))
		}
	case "remove-exclude":
		if len(args) != 2 {
			return usage()
		}
		path := args[1]
		key = "excluded_folders"
		change = func(c *contract.Config) error { return config.RemoveExcluded(c, path) }
	case "add-test-data":
		if len(args) != 2 {
			return usage()
		}
		path := args[1]
		key = "test_data"
		change = func(c *contract.Config) error {
			if err := config.AddTestData(c, path); err != nil {
				return err
			}
			// It hides findings, malicious ones too: as hard to do from a
			// script as muting.
			return confirmed(stderr, false, "marking test data", "Findings that are only in lockfiles under "+path+" will stop moving the icon, malicious packages and exploited advisories too, unless their packages are installed. Type the folder's name", lastName(path))
		}
	case "remove-test-data":
		if len(args) != 2 {
			return usage()
		}
		path := args[1]
		key = "test_data"
		change = func(c *contract.Config) error { return config.RemoveTestData(c, path) }
	case "add-server":
		fs := flag.NewFlagSet("add-server", flag.ContinueOnError)
		fs.SetOutput(stderr)
		deploy := fs.String("deploy-path", "", "folders with deployed apps, comma separated (not read yet)")
		allow := fs.Bool("allow-prompts", false, "read it in scheduled scans too, even if connecting may ask for approval")
		alias, rest := firstArg(args[1:])
		if err := fs.Parse(rest); err != nil || alias == "" || fs.NArg() > 0 {
			return usage()
		}
		var paths []string
		if *deploy != "" {
			paths = strings.Split(*deploy, ",")
		}
		// Outside the lock: ssh -G reads the user's configuration and may
		// take a moment.
		h, err := resolveHost(alias)
		if err != nil {
			return fail(err)
		}
		saved = describeHost(h) + describePrompts(h, *allow)
		key = "servers"
		change = func(c *contract.Config) error { return config.AddServer(c, alias, paths, *allow) }
	case "remove-server":
		if len(args) != 2 {
			return usage()
		}
		alias := args[1]
		key = "servers"
		change = func(c *contract.Config) error {
			if err := config.RemoveServer(c, alias); err != nil {
				return err
			}
			return confirmed(stderr, true, "removing a server", "HeedGuard will stop reading the server "+alias+". Type its name", alias)
		}
	case "set":
		if len(args) != 3 {
			return usage()
		}
		key = args[1]
		change = func(c *contract.Config) error { return config.Set(c, args[1], args[2]) }
	default:
		return usage()
	}

	if err := st.Lock(); err != nil {
		return fail(err)
	}
	defer st.Unlock()
	c, err := config.Load(st)
	if err != nil {
		return fail(err)
	}
	if err := change(&c); err != nil {
		return fail(err)
	}
	if err := config.Save(st, c); err != nil {
		return fail(err)
	}
	now := clock()
	done := "Saved. It applies from the next scan."
	if args[0] == "remove-server" {
		// Without waiting for a scan. The server is out of the configuration
		// already, so if this fails the next match does it.
		done = "Saved. Its findings are gone from HeedGuard."
		if err := forgetRemoved(st, c, now); err != nil {
			fmt.Fprintln(stderr, "heedguard config: its findings stay until the next match:", err)
			done = "Saved."
		}
	}
	if key == shellHistoryKey {
		done = "Saved."
		if err := applyShellHistory(st, c, now); err != nil {
			fmt.Fprintln(stderr, "heedguard config: the findings stay as they are until the next match:", err)
		}
	}
	if err := logConfig(st, key, now); err != nil {
		return fail(err)
	}
	// Whoever is at the screen hears of a removal, even if it was not them.
	var gone string
	switch args[0] {
	case "remove-folder":
		gone = "Stopped watching " + args[1]
	case "add-exclude":
		gone = "Stopped reading the lockfiles under " + args[1]
	case "remove-server":
		gone = "Stopped reading the server " + args[1]
	case "add-test-data":
		gone = "Findings only in " + args[1] + " no longer move the icon"
	}
	if gone != "" {
		if err := notify("HeedGuard", gone); err != nil {
			fmt.Fprintln(stderr, "heedguard config: notification:", err)
		}
	}
	fmt.Fprint(stdout, saved)
	fmt.Fprintln(stdout, done)
	return ExitOK
}

const shellHistoryKey = "checks.shell_history"

// logConfig logs a change of a setting.
func logConfig(st *store.Store, key string, now time.Time) error {
	line := contract.Activity{
		Header: contract.Header{Kind: contract.KindActivity, SchemaVersion: contract.Versions[contract.KindActivity]},
		At:     now.UTC(), Run: advisories.RunID(now), Type: "config", Key: key,
		Origin: &contract.Origin{Via: "cli", Interactive: interactive()},
	}
	if fromApp() {
		line.Origin = &contract.Origin{Via: "app"}
	}
	return st.AppendActivity(now.Local().Format("2006-01-02"), line)
}

// applyShellHistory brings the findings in line with the setting without
// waiting for a match: turned off, the days taken from the history go at
// once. What it had hidden comes back with the next match. The caller holds
// the lock.
func applyShellHistory(st *store.Store, c contract.Config, now time.Time) error {
	f, err := findings.Read(st)
	if err != nil || f == nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if !scan.UseShellHistory(f.Findings, c.Checks.ShellHistory, home, now) {
		return nil
	}
	f.GeneratedAt = now.UTC()
	return findings.Write(st, f)
}

// tellShellHistory says, once and to someone at a terminal, that the shell's
// history is going to be read, and from then on it is. It goes after a scan,
// so that there is time to turn it off before anything is read. The app tells
// in its own way.
func tellShellHistory(st *store.Store, stderr io.Writer) {
	if c, err := config.Load(st); err != nil || c.Checks.ShellHistory != nil || !interactive() || fromApp() {
		return
	}
	if st.Lock() != nil {
		return // the next scan says it
	}
	defer st.Unlock()
	c, err := config.Load(st)
	if err != nil || c.Checks.ShellHistory != nil {
		return
	}
	on := true
	c.Checks.ShellHistory = &on
	if err := config.Save(st, c); err != nil {
		return
	}
	fmt.Fprint(stderr, "\n", wrap.Text("", "From the next scan, HeedGuard looks in your shell history for when you last used a tool, so as not to suggest removing what you use. "+
		"It keeps only the tool's name and the day, never the commands, and nothing leaves this computer. To turn it off: heedguard config set "+shellHistoryKey+" false", 0))
	if err := logConfig(st, shellHistoryKey, clock()); err != nil {
		fmt.Fprintln(stderr, "heedguard scan:", err)
	}
}

// forgetRemoved drops from findings.json what is about servers that are not
// in the configuration. The caller holds the lock.
func forgetRemoved(st *store.Store, c contract.Config, now time.Time) error {
	f, err := findings.Read(st)
	if err != nil || f == nil {
		return err
	}
	ids := map[string]bool{scan.Local: true}
	for _, s := range c.Servers {
		ids[s.Alias] = true
	}
	if !findings.KeepMachines(f, ids, now.UTC()) {
		return nil
	}
	f.GeneratedAt = now.UTC()
	return findings.Write(st, f)
}

// confirmed is nil once the user agreed to a change that makes HeedGuard see
// less: at a terminal, by typing want after the prompt; or in the app, where
// app allows it, which asked before calling (its signature says it is the
// app).
func confirmed(stderr io.Writer, app bool, what, prompt, want string) error {
	if app && fromApp() {
		return nil
	}
	if !interactive() {
		if app {
			return errors.New(what + " needs you at a terminal, or the HeedGuard app")
		}
		return errors.New(what + " needs you at a terminal")
	}
	fmt.Fprint(stderr, prompt+" to confirm: ")
	line, _ := bufio.NewReader(confirmInput).ReadString('\n')
	if strings.TrimSpace(line) != want {
		return errors.New("not confirmed; nothing changed")
	}
	return nil
}

// resolveHost and sshAliases are sshconf's; seams for the tests.
var (
	resolveHost = sshconf.Resolve
	sshAliases  = sshconf.Aliases
)

// sshHosts lists the aliases of the user's SSH configuration, or says where
// one connects, without connecting or saving anything.
func sshHosts(args []string, stdout, stderr io.Writer, usage func() int, fail func(error) int) int {
	fs := flag.NewFlagSet("ssh-hosts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print a document of kind ssh_hosts")
	alias, rest := firstArg(args)
	if err := fs.Parse(rest); err != nil || fs.NArg() > 0 {
		return usage()
	}
	doc := contract.SSHHosts{Header: contract.Header{Kind: contract.KindSSHHosts, SchemaVersion: contract.Versions[contract.KindSSHHosts]}}
	if alias == "" {
		doc.Aliases = sshAliases()
	} else {
		h, err := resolveHost(alias)
		if err != nil {
			return fail(err)
		}
		doc.Host = &contract.SSHHost{Alias: h.Alias, HostName: h.HostName, User: h.User, Port: h.Port, Via: h.Via(), Prompts: h.Prompts, NotConfigured: h.NotConfigured}
		if !*asJSON {
			fmt.Fprint(stdout, describeHost(h))
			if len(h.Prompts) > 0 {
				fmt.Fprint(stdout, wrap.Text("", "Connecting may ask you to approve it: "+strings.Join(h.Prompts, "; ")+".", 2))
			}
			return ExitOK
		}
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(doc); err != nil {
			return fail(err)
		}
		return ExitOK
	}
	for _, a := range doc.Aliases {
		fmt.Fprintln(stdout, a)
	}
	return ExitOK
}

// describeHost says where HeedGuard will connect, and through what proxy,
// before the server is saved.
func describeHost(h sshconf.Host) string {
	dest := h.HostName
	if strings.Contains(dest, ":") {
		dest = "[" + dest + "]"
	}
	if h.User != "" {
		dest = h.User + "@" + dest
	}
	if h.Port != "" && h.Port != "22" {
		dest += ":" + h.Port
	}
	out := fmt.Sprintf("%s connects to %s\n", h.Alias, dest)
	if v := h.Via(); v != "" {
		out += wrap.Text("", "through "+v+", from your SSH configuration", 2)
	}
	// A plain name may be a mistyped alias.
	if h.NotConfigured && !strings.Contains(h.Alias, "@") {
		out += wrap.Text("", "It is not in ~/.ssh/config, so ssh takes it as the server's own name.", 2)
	}
	return out
}

// describePrompts explains, when connecting may ask for approval, that
// scheduled scans leave the server out unless the user allowed it.
func describePrompts(h sshconf.Host, allowed bool) string {
	if len(h.Prompts) == 0 {
		return ""
	}
	out := wrap.Text("", "Connecting may ask you to approve it: "+strings.Join(h.Prompts, "; ")+".", 2)
	if allowed {
		return out + wrap.Text("", "Scheduled scans will read it anyway, as you asked: the approval may appear while you are away, and the scan waits up to 60 seconds for it.", 2)
	}
	return out + wrap.Text("", fmt.Sprintf("So that no approval appears while you are away, scheduled scans leave it out: only heedguard scan, run by you, reads it. To read it in scheduled scans too, add it with --allow-prompts (heedguard config remove-server %s, then heedguard config add-server %s --allow-prompts).", h.Alias, h.Alias), 2)
}

// firstArg takes a leading positional argument before the flags.
func firstArg(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func lastName(p string) string {
	p = strings.TrimRight(p, "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func printConfig(w io.Writer, c contract.Config) {
	fmt.Fprintln(w, "Home folder: read, except tool caches (~/.*), ~/Library and ~/go/pkg")
	if len(c.ExcludedFolders) > 0 {
		fmt.Fprintln(w, "Excluded folders:")
		for _, e := range c.ExcludedFolders {
			fmt.Fprint(w, wrap.Text("  ", e, 4))
		}
	}
	fmt.Fprintln(w, "Extra folders, outside home:")
	if len(c.WatchedFolders) == 0 {
		fmt.Fprintln(w, "  none (add one with: heedguard config add-folder PATH)")
	}
	for _, f := range c.WatchedFolders {
		line := f.Path
		if len(f.Exclude) > 0 {
			line += "  (skipping " + strings.Join(f.Exclude, ", ") + ")"
		}
		fmt.Fprint(w, wrap.Text("  ", line, 4))
	}
	if len(c.TestData) > 0 {
		fmt.Fprintln(w, "Test data (their findings do not move the icon):")
		for _, t := range c.TestData {
			fmt.Fprint(w, wrap.Text("  ", t, 4))
		}
	}
	fmt.Fprintln(w, "Servers:")
	if len(c.Servers) == 0 {
		fmt.Fprintln(w, "  none (add one with: heedguard config add-server user@server)")
	}
	for _, s := range c.Servers {
		line := s.Alias
		if len(s.DeployPaths) > 0 {
			line += "  (deploys in " + strings.Join(s.DeployPaths, ", ") + ")"
		}
		if s.AllowPrompts {
			line += "  (read in scheduled scans even if it asks for approval)"
		}
		fmt.Fprint(w, wrap.Text("  ", line, 4))
	}
	fmt.Fprint(w, wrap.Text("", fmt.Sprintf("Schedule: advisories every %s on power, %s on battery; scan every %s",
		c.Schedule.AdvisoriesOnPower, c.Schedule.AdvisoriesOnBattery, c.Schedule.Scan), 2))
	fmt.Fprintf(w, "Triage with Claude: %v\n", c.Triage.Enabled)
	fmt.Fprintf(w, "Send to Claude: %s\n", c.SendToClaude.Target)
}
