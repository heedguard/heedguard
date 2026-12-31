package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/progress"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/sshconf"
	"github.com/heedguard/heedguard/internal/status"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/version"
	"github.com/heedguard/heedguard/internal/wrap"
)

// scanCmd reads this Mac, matches it against the local advisories and
// writes the findings. It downloads nothing: `update` does.
func scanCmd(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("scan", flag.ContinueOnError)
	fl.SetOutput(stderr)
	quiet := fl.Bool("quiet", false, "print nothing but errors")
	var ids []string
	fl.Func("finding", "read again only what this finding is about; it can be repeated", func(s string) error {
		ids = append(ids, s)
		return nil
	})
	var paths []string
	fl.Func("path", "read again only this lockfile, manifest or global folder, new, changed or deleted; it can be repeated", func(s string) error {
		p, err := filepath.Abs(s)
		paths = append(paths, p)
		return err
	})
	if err := fl.Parse(args); err != nil {
		return ExitError
	}
	if fl.NArg() > 0 || len(ids) > 0 && len(paths) > 0 {
		fmt.Fprintln(stderr, "usage: heedguard scan [--quiet] [--finding F-XXXXXXXXXX]... | [--path PATH]...")
		return ExitError
	}
	st, err := openStore()
	if err != nil {
		fmt.Fprintln(stderr, "heedguard scan:", err)
		return ExitError
	}
	defer progress.Begin(st.Paths.Data, "scan")()
	if len(ids) > 0 {
		code, ok := recheck(st, ids, *quiet, stdout, stderr)
		if ok {
			return code
		}
		// Nothing saved to start from: a full scan answers too.
	}
	if len(paths) > 0 {
		if code, ok := scanPaths(st, paths, *quiet, stdout, stderr); ok {
			return code
		}
	}
	code := doScan(st, *quiet, false, nil, stdout, stderr)
	if code == ExitOK && !*quiet {
		tellShellHistory(st, stderr)
	}
	return code
}

// recheck reads again only what the findings are about. It returns
// false when there is no earlier scan to start from.
func recheck(st *store.Store, ids []string, quiet bool, stdout, stderr io.Writer) (code int, ok bool) {
	fail := func(err error) (int, bool) {
		if errors.Is(err, store.ErrBusy) {
			err = errors.New("another HeedGuard run is in progress; try again in a minute")
		}
		fmt.Fprintln(stderr, "heedguard scan:", err)
		return ExitError, true
	}
	doc, err := findings.Read(st)
	if err != nil {
		return fail(err)
	}
	if doc == nil {
		return ExitOK, false
	}
	var state contract.State
	if err := st.ReadJSON(store.StateFile, contract.KindState, &state); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(err)
	}
	for i, id := range ids {
		f, err := findFinding(doc.Findings, state.Identities, id)
		if err != nil {
			return fail(err)
		}
		ids[i] = f.ID
	}
	cfg, err := config.Load(st)
	if err != nil {
		return fail(err)
	}
	env, err := inventoryEnv()
	if err != nil {
		return fail(err)
	}
	progress.Phase("match", "", 0, 0)
	rep, unread, err := scan.Recheck(context.Background(), st, advisories.Open(st.Paths.Cache), env, cfg, ids, clock,
		scan.Options{EngineVersion: version.Version, Run: advisories.RunID(clock())})
	if errors.Is(err, scan.ErrNoInput) {
		return ExitOK, false
	}
	if err != nil {
		return fail(err)
	}
	for _, p := range unread {
		fmt.Fprint(stderr, wrap.Text("heedguard scan: ", fmt.Sprintf("could not read %q: it stays as the last scan saw it", p), 2))
	}
	if !quiet {
		for _, id := range ids {
			state := "no longer found"
			for _, f := range rep.Findings.Findings {
				if f.ID == id {
					state = f.State
				}
			}
			fmt.Fprintf(stdout, "%s: %s\n", id, state)
		}
		fmt.Fprint(stdout, wrap.Text("", "Only the places already known were read; heedguard scan looks for new ones.", 2))
	}
	return ExitOK, true
}

// scanPaths reads again only what is at the paths. It returns false when
// there is no earlier scan to start from.
func scanPaths(st *store.Store, paths []string, quiet bool, stdout, stderr io.Writer) (code int, ok bool) {
	fail := func(err error) (int, bool) {
		if errors.Is(err, store.ErrBusy) {
			err = errors.New("another HeedGuard run is in progress; try again in a minute")
		}
		fmt.Fprintln(stderr, "heedguard scan:", err)
		return ExitError, true
	}
	cfg, err := config.Load(st)
	if err != nil {
		return fail(err)
	}
	env, err := inventoryEnv()
	if err != nil {
		return fail(err)
	}
	progress.Phase("match", "", 0, 0)
	start := clock()
	rep, err := scan.Paths(st, advisories.Open(st.Paths.Cache), env, cfg, paths, clock,
		scan.Options{EngineVersion: version.Version, Run: advisories.RunID(start)})
	if errors.Is(err, scan.ErrNoInput) {
		return ExitOK, false
	}
	if err != nil {
		return fail(err)
	}
	for _, p := range rep.Ignored {
		fmt.Fprint(stderr, wrap.Text("heedguard scan: ", fmt.Sprintf("%q is not something a scan reads", p), 2))
	}
	for _, p := range rep.Unread {
		fmt.Fprint(stderr, wrap.Text("heedguard scan: ", fmt.Sprintf("could not read %q: it stays as the last scan saw it", p), 2))
	}
	if rep.Report == nil {
		if len(rep.Ignored)+len(rep.Unread) > 0 {
			return ExitError, true
		}
		if !quiet {
			fmt.Fprintln(stdout, "Nothing there, and nothing known of it.")
		}
		return ExitOK, true
	}
	if !quiet {
		f := rep.Findings
		fmt.Fprintf(stdout, "Read again; %d findings open, %d need attention.\n",
			countRows(f, func(contract.Finding) bool { return true }), countRows(f, func(fd contract.Finding) bool { return fd.CountsForIcon }))
		fmt.Fprintln(stdout, "Details: heedguard status")
	}
	return ExitOK, true
}

// doScan is the body of scan, also run by the scheduled run, which passes
// the advisories its update just changed so that the log says what they
// brought. A scheduled scan leaves out the servers whose connection may ask
// for approval, unless the user allowed it.
func doScan(st *store.Store, quiet, scheduled bool, changed map[string][]string, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		if errors.Is(err, store.ErrBusy) {
			fmt.Fprintln(stderr, "heedguard scan: another HeedGuard run is in progress; try again in a minute")
		} else {
			fmt.Fprintln(stderr, "heedguard scan:", err)
		}
		return ExitError
	}
	cfg, err := config.Load(st)
	if err != nil {
		return fail(err)
	}
	env, err := inventoryEnv()
	if err != nil {
		return fail(err)
	}
	start := clock()
	progress.Phase("inventory", "", 0, 0)
	in := scan.Collect(env, cfg, inventoryHost().Name, start)
	if err := in.CarryUnread(st.Paths.Cache); err != nil {
		return fail(err)
	}
	var aliases []string
	var skipped []scan.ServerScan
	for _, s := range cfg.Servers {
		if scheduled && !s.AllowPrompts {
			// An error here is left to the read, which reports it.
			if why, err := hostPrompts(s.Alias); err == nil && len(why) > 0 {
				skipped = append(skipped, scan.ServerScan{ID: s.Alias, ScannedAt: clock().UTC(), Status: "skipped", ErrorCode: contract.ErrorCodePrompts,
					Error: fmt.Sprintf("Left out of scheduled scans: connecting may ask you to approve it (%s). Run heedguard scan to read it, or add it again with --allow-prompts.", strings.Join(why, "; "))})
				continue
			}
		}
		aliases = append(aliases, s.Alias)
	}
	if len(aliases) > 0 {
		progress.Phase("servers", "", 0, len(aliases))
		in.CollectServers(context.Background(), aliases, clock)
	}
	in.Servers = append(in.Servers, skipped...)
	now := clock()
	progress.Phase("match", "", 0, 0)
	rep, err := scan.Evaluate(st, advisories.Open(st.Paths.Cache), &in, scan.Options{
		EngineVersion: version.Version, Run: advisories.RunID(start), Now: now, Full: true, PreviousFrom: st.Paths.Cache, Changed: changed})
	if err != nil {
		return fail(err)
	}
	if err := scan.Save(st.Paths.Cache, in); err != nil {
		return fail(err)
	}
	if err := in.SaveWatch(st.Paths.Cache, now); err != nil {
		return fail(err)
	}
	if !quiet {
		f := rep.Findings
		read := in.PackagesRead()
		fmt.Fprintf(stdout, "%d packages read in %s; %d findings open, %d need attention.\n",
			read, now.Sub(start).Round(100*time.Millisecond), countRows(f, func(contract.Finding) bool { return true }),
			countRows(f, func(fd contract.Finding) bool { return fd.CountsForIcon }))
		var missing []string
		for _, nv := range f.NotVerifiable {
			if nv.Reason == "not_downloaded" {
				missing = append(missing, strings.TrimPrefix(nv.Check, "advisories:"))
			}
		}
		if len(missing) > 0 {
			slices.Sort(missing)
			missing = slices.Compact(missing)
			fmt.Fprint(stdout, wrap.Text("", fmt.Sprintf("No advisories downloaded yet for %s: run heedguard update.", strings.Join(missing, ", ")), 2))
		}
		for _, s := range in.Servers {
			if s.Status != "ok" {
				fmt.Fprint(stdout, wrap.Text("", fmt.Sprintf("Could not read %s: %s", s.ID, s.Error), 2))
			}
		}
		fmt.Fprintln(stdout, "Details: heedguard status")
	}
	for _, e := range in.Errors {
		if strings.Contains(e, "limit reached") {
			fmt.Fprint(stderr, wrap.Text("heedguard scan: ", e, 2))
		}
	}
	return ExitOK
}

// hostPrompts is sshconf.Prompts; a seam for the tests.
var hostPrompts = sshconf.Prompts

// countRows counts the open findings that pass, as status and the app show
// them.
func countRows(f *contract.Findings, pass func(contract.Finding) bool) int {
	n := 0
	for _, row := range status.Rows(f.Findings) {
		if row[0].State == "open" && pass(row[0]) {
			n++
		}
	}
	return n
}
