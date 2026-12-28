package cli

import (
	"errors"
	"flag"
	"fmt"
	"github.com/heedguard/heedguard/internal/progress"
	"io"
	"os"
	"os/exec"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/schedule"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/version"
	"github.com/heedguard/heedguard/internal/wrap"
)

// Seams for the tests.
var (
	readPower = func() schedule.Power {
		batt, err := exec.Command("/usr/bin/pmset", "-g", "batt").Output()
		if err != nil {
			return schedule.Power{Percent: -1}
		}
		settings, _ := exec.Command("/usr/bin/pmset", "-g").Output()
		return schedule.ParsePower(string(batt), string(settings))
	}
	newAgent = schedule.NewAgent
)

// runCmd is what the LaunchAgent calls every few minutes:
// it updates the advisories and scans when each is due, by the schedule
// in config.json and the power source. Most calls find nothing due and
// return at once. Another run holding the lock is not an error: this one
// leaves the work to it.
func runCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: heedguard run")
		return ExitError
	}
	if a, err := newAgent(); err == nil {
		a.TrimErrLog()
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "heedguard run:", err)
		return ExitError
	}
	st, err := openStore()
	if err != nil {
		return fail(err)
	}
	end := progress.Begin(st.Paths.Data, "run")
	defer end()
	cfg, err := config.Load(st)
	if err != nil {
		return fail(err)
	}
	var state contract.State
	if err := st.ReadJSON(store.StateFile, contract.KindState, &state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(err)
	}
	now := clock()
	power := readPower()
	plan := schedule.Decide(cfg, state, power, now)
	if plan.Skipped != "" {
		fmt.Fprintln(stdout, "scan due but not started:", plan.Skipped)
	}
	code := ExitOK
	var changed map[string][]string
	run := advisories.RunID(now)
	// After an upgrade the findings are still the old engine's: it offers
	// the release that is now installed. A scan writes them all again.
	doc, _ := findings.Read(st)
	renewed := !plan.Scan && doc != nil && doc.EngineVersion != version.Version
	if plan.Update {
		if err := schedule.MarkAttempt(st, "update", now); errors.Is(err, store.ErrBusy) {
			fmt.Fprintln(stdout, "another HeedGuard run is in progress; leaving the work to it")
			return ExitOK
		} else if err != nil {
			return fail(err)
		}
		in, err := scan.LoadHeader(st.Paths.Cache)
		if err != nil {
			return fail(err)
		}
		list := advisories.Known()
		if in != nil {
			list = in.Ecosystems()
		}
		var c int
		// A scan or a full match right after covers everything, so the
		// update does not match.
		c, changed = doUpdate(st, in, list, run, !plan.Scan && !renewed, false, stdout, stderr)
		code = max(code, c)
	}
	if renewed {
		code = max(code, matchAgain(st, run, changed, stdout, stderr))
	}
	if plan.Scan {
		if err := schedule.MarkAttempt(st, "scan", clock()); errors.Is(err, store.ErrBusy) {
			fmt.Fprintln(stdout, "another HeedGuard run is in progress; leaving the work to it")
			return code
		} else if err != nil {
			return fail(err)
		}
		code = max(code, doScan(st, true, true, changed, stdout, stderr))
	} else if !cfg.Schedule.Watch {
		noteWatch(st, doc, nil, stderr)
	} else if schedule.Look(power, scan.LastLook(st.Paths.Cache), now) {
		c, err := readChanges(st, cfg, schedule.Rescan(state, power, now), stdout, stderr)
		if err != nil {
			fmt.Fprintln(stderr, "heedguard run: looking for changes:", err)
			c = ExitError
		}
		code = max(code, c)
		noteWatch(st, doc, err, stderr)
		if err == nil {
			code = max(code, freshen(st, power, stdout, stderr))
		}
	}
	if plan.Update {
		// The first download is large: only on power.
		end()
		syncCVEs(st, run, power.Known && !power.OnBattery && !power.LowPower, stdout, stderr)
	}
	return code
}

// readChanges looks for new, changed and deleted lockfiles, manifests and
// global packages, and reads only those. When it cannot tell what changed it
// scans everything, if rescan allows it now.
func readChanges(st *store.Store, cfg contract.Config, rescan bool, stdout, stderr io.Writer) (int, error) {
	env, err := inventoryEnv()
	if err != nil {
		return ExitError, err
	}
	c, err := scan.LookForChanges(st.Paths.Cache, env, cfg, clock())
	if err == nil && len(c.Paths) > 0 {
		progress.Phase("match", "", 0, 0)
		var rep *scan.PathsReport
		rep, err = scan.Paths(st, advisories.Open(st.Paths.Cache), env, cfg, c.Paths, clock,
			scan.Options{EngineVersion: version.Version, Run: advisories.RunID(clock())})
		if err == nil {
			for _, p := range rep.Unread {
				// It is read once it changes again, as when its package
				// manager finishes writing it.
				fmt.Fprint(stderr, wrap.Text("heedguard run: ", fmt.Sprintf("could not read %q: it stays as the last scan saw it", p), 2))
			}
			if rep.Report != nil {
				fmt.Fprintln(stdout, "Read what changed on this Mac.")
			}
		}
	}
	switch {
	case errors.Is(err, store.ErrBusy):
		return ExitOK, nil // the next run finds the same changes
	case errors.Is(err, scan.ErrNoWatch), errors.Is(err, scan.ErrNoInput):
		if !rescan {
			return ExitOK, nil
		}
		fmt.Fprintln(stdout, "Nothing to compare this Mac with: scanning it all.")
		if err := schedule.MarkAttempt(st, "scan", clock()); errors.Is(err, store.ErrBusy) {
			return ExitOK, nil
		} else if err != nil {
			return ExitError, err
		}
		return doScan(st, true, true, nil, stdout, stderr), nil
	case err != nil:
		return ExitError, err
	}
	if err := c.Done(st.Paths.Cache, clock()); err != nil {
		return ExitError, err
	}
	return ExitOK, nil
}

// freshen asks now for the advisories of the ecosystems that got new packages,
// instead of at the next update, and matches again with what they bring. It is
// the usual incremental download: the server sees the ecosystem, never the
// package. Without a connection the match with the copy there was stands.
func freshen(st *store.Store, power schedule.Power, stdout, stderr io.Writer) int {
	var state contract.State
	if err := st.ReadJSON(store.StateFile, contract.KindState, &state); err != nil {
		fmt.Fprintln(stderr, "heedguard run:", err)
		return ExitError
	}
	now := clock()
	list := schedule.Wanted(state, power, now)
	if len(list) == 0 {
		return ExitOK
	}
	in, err := scan.LoadHeader(st.Paths.Cache)
	if err != nil {
		fmt.Fprintln(stderr, "heedguard run:", err)
		return ExitError
	}
	code, _ := doUpdate(st, in, list, advisories.RunID(now), true, true, stdout, stderr)
	return code
}

// noteWatch leaves in findings.json whether looking for changes failed, so
// that the app and status say it, and not only launchd's log. doc is what this
// run found there: when it agrees, nothing is written.
func noteWatch(st *store.Store, doc *contract.Findings, failure error, stderr io.Writer) {
	if failure == nil && !findings.WatchFailed(doc) {
		return
	}
	if err := findings.NoteWatch(st, failure, clock()); err != nil && !errors.Is(err, store.ErrBusy) {
		fmt.Fprintln(stderr, "heedguard run:", err)
	}
}

// matchAgain matches all of the saved inventory. Without one, or with one of
// a format this engine does not read, the next scan does it.
func matchAgain(st *store.Store, run string, changed map[string][]string, stdout, stderr io.Writer) int {
	in, err := scan.Load(st.Paths.Cache)
	if err == nil && in == nil {
		return ExitOK
	}
	if err == nil {
		progress.Phase("match", "", 0, 0)
		_, err = scan.Evaluate(st, advisories.Open(st.Paths.Cache), in, scan.Options{
			EngineVersion: version.Version, Run: run, Now: clock(), Changed: changed})
	}
	if errors.Is(err, store.ErrBusy) {
		// The next run sees the same and tries again.
		return ExitOK
	}
	if err != nil {
		fmt.Fprintln(stderr, "heedguard run: matching again:", err)
		return ExitError
	}
	fmt.Fprintln(stdout, "Matched again with this version of HeedGuard.")
	return ExitOK
}

// scheduleCmd removes or shows the LaunchAgent of the command-line beta. The app runs the
// engine with an agent of its own.
func scheduleCmd(args []string, stdout, stderr io.Writer) int {
	usage := func() int {
		fmt.Fprintln(stderr, "usage: heedguard schedule uninstall|retire|status")
		return ExitError
	}
	if len(args) != 1 {
		return usage()
	}
	a, err := newAgent()
	if err != nil {
		fmt.Fprintln(stderr, "heedguard schedule:", err)
		return ExitError
	}
	switch args[0] {
	case "uninstall":
		if err := a.Uninstall(); err != nil {
			fmt.Fprintln(stderr, "heedguard schedule:", err)
			return ExitError
		}
		fmt.Fprintln(stdout, "Removed the background task of the command-line version. The app has its own.")
	case "retire":
		return retireAgent(a, stdout, stderr)
	case "status":
		s := a.Status()
		switch {
		case !s.Installed && !s.Loaded:
			fmt.Fprintln(stdout, "The background task of the command-line version is not installed. The app has its own.")
		case !s.Loaded:
			fmt.Fprint(stdout, wrap.Text("", fmt.Sprintf("Installed but not loaded by launchd: %s. Remove it with: heedguard schedule uninstall", a.PlistPath()), 2))
		default:
			fmt.Fprint(stdout, wrap.Text("Installed and loaded: ", a.PlistPath(), 2))
			if s.Program != "" {
				fmt.Fprint(stdout, wrap.Text("Runs: ", s.Program, 2))
			}
			if s.LastExit != "" {
				fmt.Fprintln(stdout, "Last exit code:", s.LastExit)
			}
		}
		st, err := openStore()
		if err == nil {
			var state contract.State
			if st.ReadJSON(store.StateFile, contract.KindState, &state) == nil {
				if state.LastUpdateAt != nil {
					fmt.Fprintln(stdout, "Advisories updated:", state.LastUpdateAt.Local().Format("2006-01-02 15:04"))
				}
				if state.LastScanAt != nil {
					fmt.Fprintln(stdout, "Last scan:", state.LastScanAt.Local().Format("2006-01-02 15:04"))
				}
			}
		}
	default:
		return usage()
	}
	return ExitOK
}

// retireAgent removes the agent of the command-line beta once the app's own agent runs
// the engine: two agents would scan twice, and the beta's one runs
// a binary outside the bundle that nothing updates. It is quiet when there
// is nothing to remove; otherwise it logs the removal in the activity log
// and says what it removed. The app and the cask run it, never the user.
func retireAgent(a *schedule.Agent, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(stderr, "heedguard schedule:", err)
		return ExitError
	}
	s := a.Status()
	if !s.Installed && !s.Loaded {
		return ExitOK
	}
	st, err := openStore()
	if err != nil {
		return fail(err)
	}
	// Under the lock, so that the log line and a run of the old agent do
	// not cross; busy means try again at the next launch.
	if err := st.Lock(); err != nil {
		return fail(err)
	}
	defer st.Unlock()
	if err := a.Uninstall(); err != nil {
		return fail(err)
	}
	now := clock()
	line := contract.Activity{
		Header: contract.Header{Kind: contract.KindActivity, SchemaVersion: contract.Versions[contract.KindActivity]},
		At:     now.UTC(), Run: advisories.RunID(now), Type: "config", Key: "schedule.phase1_agent",
		Change: "removed", Detail: s.Program,
		Origin: &contract.Origin{Via: "app", Interactive: false},
	}
	if err := st.AppendActivity(now.Local().Format("2006-01-02"), line); err != nil {
		return fail(err)
	}
	msg := "Removed the LaunchAgent of the command-line beta (" + schedule.Label + ")"
	if s.Program != "" {
		msg += ", which ran " + s.Program
	}
	fmt.Fprint(stdout, wrap.Text("", msg+". The app's own agent runs HeedGuard from now on.", 2))
	return ExitOK
}
