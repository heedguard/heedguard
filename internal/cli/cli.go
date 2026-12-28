// Package cli parses the command line and dispatches subcommands.
// It only wires packages together: subcommands live in their own packages.
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/progress"
	"github.com/heedguard/heedguard/internal/safeio"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/version"
	"github.com/heedguard/heedguard/internal/wrap"
)

// Exit codes shared by every subcommand. Status-specific codes
// (1, 2, 4, 5) are returned by the status subcommand.
const (
	ExitOK    = 0
	ExitError = 3
)

const usage = `usage: heedguard <command> [flags]

commands:
  run       what launchd calls: update and scan when they are due
  schedule  remove or show the background task of the command-line version
  scan      read this Mac, match it against the advisories and save the findings
  update    download new advisories (OSV, Homebrew and CISA KEV) and match again
  status    show the findings; the exit code says what needs doing
  check     does an advisory or a package affect this Mac? Offline, same exit codes
  mute      mute a finding or a repo, or accept a finding's risk
  config    show or change the configuration
  log       show the activity log, one line per run
  inventory list installed software and the packages of lockfiles, without matching
  version   print the version
`

// MemoryLimit is the Go runtime's soft memory limit for every subcommand.
// Below the 300 MB budget with room for what the runtime does not count
// (the binary, stacks): on a real tree of 101,000 packages a scan peaked at
// 282 MiB of RSS with 256 MiB and at 251 MiB with 200 MiB, in the same
// time and about a second more of CPU.
const MemoryLimit = 200 << 20

// Run executes one invocation and returns its exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	// Paths, names and servers' answers reach both: none may drive the
	// terminal.
	stdout, stderr = safeio.Printer{W: stdout}, safeio.Printer{W: stderr}
	// A soft memory limit keeps the heap near what is live
	// (300 MB). The user's GOMEMLIMIT wins.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(MemoryLimit)
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitError
	}
	switch args[0] {
	case "version", "--version":
		fmt.Fprintf(stdout, "heedguard %s\n", version.Version)
		return ExitOK
	case "update":
		return notifyUrgent(update(args[1:], stdout, stderr))
	case "mute":
		return mute(args[1:], stdout, stderr)
	case "scan":
		return notifyUrgent(scanCmd(args[1:], stdout, stderr))
	case "run":
		return notifyUrgent(runCmd(args[1:], stdout, stderr))
	case "schedule":
		return scheduleCmd(args[1:], stdout, stderr)
	case "status":
		return statusCmd(args[1:], stdout, stderr)
	case "config":
		return configCmd(args[1:], stdout, stderr)
	case "log":
		return logCmd(args[1:], stdout, stderr)
	case "inventory":
		return inventoryCmd(args[1:], stdout, stderr)
	case "check":
		return checkCmd(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	default:
		fmt.Fprintf(stderr, "heedguard: unknown command %q\n\n%s", args[0], usage)
		return ExitError
	}
}

// update downloads advisories: by default only for the
// ecosystems the last scan found, or every known one before the first
// scan. When something changed and a scan exists, it matches the saved
// inventory again, so new advisories reach the findings without a scan.
func update(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ecos := fs.String("ecosystems", "", "ecosystems to update, comma separated (default: those installed; known: "+strings.Join(advisories.Known(), ", ")+")")
	cves := fs.Bool("cves", false, "download the list of every CVE now, about 700 MB, if there is no copy yet; on its own it waits for a scheduled run on power")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	st, err := openStore()
	if err != nil {
		fmt.Fprintln(stderr, "heedguard update:", err)
		return ExitError
	}
	end := progress.Begin(st.Paths.Data, "update")
	defer end()
	in, err := scan.LoadHeader(st.Paths.Cache)
	if err != nil {
		fmt.Fprintln(stderr, "heedguard update:", err)
		return ExitError
	}
	var list []string
	switch {
	case *ecos != "":
		list = strings.Split(*ecos, ",")
		for _, e := range list {
			if !advisories.IsKnown(e) {
				fmt.Fprintf(stderr, "heedguard update: unknown ecosystem %q (known: %s, and releases such as Debian:13, Ubuntu:noble, Alpine:v3.20, Rocky Linux:9, AlmaLinux:9)\n", e, strings.Join(advisories.Known(), ", "))
				return ExitError
			}
		}
	case in != nil:
		list = in.Ecosystems()
	default:
		list = advisories.Known()
	}
	run := advisories.RunID(clock())
	code, _ := doUpdate(st, in, list, run, true, false, stdout, stderr)
	end()
	if !syncCVEs(st, run, *cves, stdout, stderr) && *cves {
		return ExitError
	}
	return code
}

// syncCVEs brings the list of every CVE up to date, or deletes it
// once it is off. It goes last and without the store's lock: the first
// download takes minutes, and no finding depends on it. So a failure is
// logged but does not make the advisories out of date.
func syncCVEs(st *store.Store, run string, full bool, stdout, stderr io.Writer) bool {
	fail := func(err error) bool {
		fmt.Fprintln(stderr, "heedguard: list of CVEs:", err)
		return false
	}
	cfg, err := config.Load(st)
	if err != nil {
		return fail(err)
	}
	if !cfg.Checks.AllCVEs {
		if err := advisories.RemoveCVEList(st.Paths.Cache); err != nil {
			return fail(err)
		}
		return true
	}
	r := newUpdater(st.Paths.Cache).SyncCVEList(context.Background(), full)
	if r.Err == nil && r.RecordsChanged == 0 {
		return true
	}
	now := clock()
	line := contract.Activity{
		Header: contract.Header{Kind: contract.KindActivity, SchemaVersion: contract.Versions[contract.KindActivity]},
		At:     now.UTC(), Run: run, Type: "cve_list",
	}
	if r.Err != nil {
		line.Type, line.Source, line.Message = "error", r.Name, r.Err.Error()
	} else {
		printSource(stdout, r)
		line.Sources = []contract.UpdateSource{{Name: r.Name, Mode: r.Mode, RecordsChanged: r.RecordsChanged, Records: r.Records,
			RecordsSkipped: r.RecordsSkipped, Bytes: r.Bytes, NewestModified: r.NewestModified}}
	}
	if err := st.Lock(); err == nil {
		err = st.AppendActivity(now.Local().Format("2006-01-02"), line)
		st.Unlock()
		if err != nil {
			return fail(err)
		}
	}
	if r.Err != nil {
		return fail(r.Err)
	}
	return true
}

func printSource(w io.Writer, r advisories.Result) {
	line := fmt.Sprintf("%-10s %-11s %7d changed %8d records %8s", r.Name, r.Mode, r.RecordsChanged, r.Records, size(r.Bytes))
	fmt.Fprintln(w, strings.TrimRight(line, " "))
}

// doUpdate downloads the advisories of list and, with rematch, matches
// the saved inventory in again when they changed (or refreshes the
// advisory status of findings.json when they did not). The scheduled run
// skips the match when a scan follows. head is the saved input's header
// (scan.LoadHeader), nil before the first scan; the match loads only the
// packages the changes can affect (scan.ScopeFor).
// partial says that list is not every ecosystem installed
// (advisories.Updater.Partial).
// It returns the exit code and the advisories that changed, by ecosystem.
func doUpdate(st *store.Store, head *scan.Input, list []string, run string, rematch, partial bool, stdout, stderr io.Writer) (int, map[string][]string) {
	u := newUpdater(st.Paths.Cache)
	u.Partial = partial
	// The list of casks and HeedGuard's own releases are fetched only while
	// their check is on.
	if cfg, err := config.Load(st); err == nil {
		list = slices.DeleteFunc(slices.Clone(list), func(e string) bool {
			return e == advisories.HomebrewCasks && !cfg.Checks.AppVersions || e == advisories.Releases && !cfg.Checks.OwnVersion
		})
		if u.PublishedDays = cfg.Checks.RecentDays; u.PublishedDays > 0 {
			for _, eco := range advisories.PublishedEcosystems {
				// Go's list is some 15 MB a day.
				if slices.Contains(list, eco) && (eco != "Go" || !readPower().OnBattery) {
					u.Published = append(u.Published, eco)
				}
			}
		}
	}
	results, err := u.Run(context.Background(), st, list, run)
	changed := map[string][]string{}
	var whole []string
	any := false
	for _, r := range results {
		printSource(stdout, r)
		if r.Err != nil {
			fmt.Fprint(stdout, wrap.Text("  ", r.Err.Error(), 4))
		}
		if r.Err == nil && (r.RecordsChanged > 0 || r.Mode == "full") {
			any = true
		}
		if eco := ecosystemOf(r.Name); eco != "" && len(r.Changed) > 0 {
			changed[eco] = r.Changed
		} else if eco != "" && r.Err == nil && (r.RecordsChanged > 0 || r.Mode == "full") {
			whole = append(whole, eco) // changed without saying which records
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "heedguard update:", err)
	}
	if rematch && any && head != nil {
		db := advisories.Open(st.Paths.Cache)
		in, merr := loadForMatch(st, db, changed, whole)
		if merr != nil {
			fmt.Fprintln(stderr, "heedguard update: matching again:", merr)
			return ExitError, changed
		}
		if in == nil {
			// The saved inventory went away meanwhile: the next scan
			// writes it again.
			return ExitOK, changed
		}
		rematchLoaded = len(in.Packages)
		progress.Phase("match", "", 0, 0)
		rep, merr := scan.Evaluate(st, db, in, scan.Options{
			EngineVersion: version.Version, Run: run, Now: clock(), Changed: changed})
		if merr != nil {
			fmt.Fprintln(stderr, "heedguard update: matching again:", merr)
			return ExitError, changed
		}
		at := func(l string) int {
			return countRows(rep.Findings, func(fd contract.Finding) bool { return fd.Level == l })
		}
		fmt.Fprintf(stdout, "Matched again: %d urgent, %d warnings, %d informational.\n", at(level.Urgent), at(level.Warning), at(level.Info))
	}
	if !rematch || !any || head == nil {
		if rerr := scan.RefreshAdvisories(st); rerr != nil {
			fmt.Fprintln(stderr, "heedguard update:", rerr)
			return ExitError, changed
		}
	}
	if err != nil {
		return ExitError, changed
	}
	return ExitOK, changed
}

// loadForMatch loads the saved input with only the packages an update can
// change, or every package when fullRematch is set.
// The records of the changes stay in db for the match.
func loadForMatch(st *store.Store, db *advisories.DB, changed map[string][]string, whole []string) (*scan.Input, error) {
	if fullRematch {
		return scan.Load(st.Paths.Cache)
	}
	scope, err := scan.ScopeFor(st, db, changed, whole)
	if err != nil {
		return nil, err
	}
	if cfg, err := config.Load(st); err == nil {
		scope.AddRecent(st.Paths.Cache, cfg.Checks.RecentDays, clock())
	}
	return scan.LoadScoped(st.Paths.Cache, scope)
}

// fullRematch makes an update match every saved package: the tests use it
// to check that the scoped match writes the same files. rematchLoaded is
// how many packages the last match after an update loaded.
var (
	fullRematch   bool
	rematchLoaded int
)

// newUpdater is a seam for the tests, which serve advisories locally.
var newUpdater = advisories.NewUpdater

// ecosystemOf maps an update source to its ecosystem: osv-npm to npm,
// homebrew to Homebrew, kev to "".
func ecosystemOf(source string) string {
	if eco, ok := strings.CutPrefix(source, "osv-"); ok {
		return eco
	}
	if eco, ok := strings.CutPrefix(source, "usn-"); ok {
		return eco
	}
	if eco, ok := advisories.PendingOfSource(source); ok {
		return eco
	}
	if source == "homebrew" {
		return advisories.Homebrew
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func size(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}
