package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/caller"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/decisions"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/identity"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/wrap"
)

// Seams for the tests.
var (
	openStore = func() (*store.Store, error) {
		p, err := store.DefaultPaths()
		if err != nil {
			return nil, err
		}
		return store.New(p)
	}
	clock       = time.Now
	interactive = func() bool { return isTerminal(os.Stdin) }
	notify      = osascriptNotify
	// fromApp: the parent process is the signed HeedGuard app.
	fromApp = caller.FromApp
)

const muteUsage = `usage:
  heedguard mute <finding> --reason TEXT --until YYYY-MM-DD
  heedguard mute <finding> --reason TEXT --accept-risk
  heedguard mute --repo PATH --reason TEXT --until YYYY-MM-DD
  heedguard mute --revoke D-XXXXXXXXXX
  heedguard mute --confirm D-XXXXXXXXXX   (only the HeedGuard app)

<finding> is its ID or an unambiguous prefix of it.
`

// mute records a decision. It writes only the tool's own
// state: decisions.json, findings.json and the activity log.
func mute(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("mute", flag.ContinueOnError)
	fl.SetOutput(stderr)
	fl.Usage = func() { fmt.Fprint(stderr, muteUsage) }
	reason := fl.String("reason", "", "why (required)")
	until := fl.String("until", "", "end of the mute, YYYY-MM-DD")
	accept := fl.Bool("accept-risk", false, "accept the risk, without a date")
	repo := fl.String("repo", "", "mute every finding of this repo")
	machine := fl.String("machine", "local", "machine of --repo")
	revoke := fl.String("revoke", "", "end a decision")
	confirm := fl.String("confirm", "", "confirm a mute waiting for the app (only the app can)")
	// Flags may come after the finding: parse what is left.
	var target string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		target, args = args[0], args[1:]
	}
	if err := fl.Parse(args); err != nil {
		return ExitError
	}
	if target == "" && fl.NArg() == 1 {
		target = fl.Arg(0)
	} else if fl.NArg() > 0 {
		fl.Usage()
		return ExitError
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "heedguard mute:", err)
		return ExitError
	}
	modes := 0
	for _, b := range []bool{target != "", *repo != "", *revoke != "", *confirm != ""} {
		if b {
			modes++
		}
	}
	if modes != 1 {
		fl.Usage()
		return ExitError
	}
	// Asked once: codesign takes a few milliseconds.
	app := fromApp()
	if *confirm != "" && !app {
		return fail(errors.New("only the HeedGuard app can confirm this mute: open the finding there and choose Confirm and mute"))
	}

	st, err := openStore()
	if err != nil {
		return fail(err)
	}
	if err := st.Lock(); err != nil {
		return fail(err)
	}
	defer st.Unlock()
	now := clock()
	today := now.Local().Format("2006-01-02")
	run := advisories.RunID(now)

	decs, err := decisions.Load(st)
	if err != nil {
		return fail(err)
	}
	doc, err := findings.Read(st)
	if err != nil {
		return fail(err)
	}
	var state contract.State
	if err := st.ReadJSON(store.StateFile, contract.KindState, &state); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fail(err)
	}

	// Who asks, for the decision and for the log.
	origin := contract.Origin{Via: "cli", Interactive: interactive()}
	if app {
		origin = contract.Origin{Via: "app"}
	}
	var changes []decisions.Change
	asked := 0 // how many of the changes the user asked for
	var targetF *contract.Finding
	switch {
	case *revoke != "":
		c, err := decisions.Revoke(decs.Decisions, *revoke, now)
		if err != nil {
			return fail(err)
		}
		changes = append(changes, *c)
	case *confirm != "":
		c, err := decisions.Confirm(decs.Decisions, *confirm)
		if err != nil {
			return fail(err)
		}
		changes = append(changes, *c)
	default:
		action := decisions.Mute
		if *accept {
			action = decisions.AcceptRisk
		}
		req := decisions.Request{Action: action, Reason: *reason, Until: *until, Origin: origin}
		if *repo != "" {
			p, err := filepath.Abs(*repo)
			if err != nil {
				return fail(err)
			}
			req.Repo = &contract.RepoRef{Machine: *machine, Path: p}
		} else {
			if doc == nil {
				return fail(errors.New("no findings yet: run heedguard scan first"))
			}
			f, err := findFinding(doc.Findings, state.Identities, target)
			if err != nil {
				return fail(err)
			}
			req.Finding, targetF = f, f
		}
		d, err := decisions.New(req, now, today)
		if err != nil {
			return fail(err)
		}
		all, c, err := decisions.Add(decs.Decisions, d, state.Identities, today)
		if err != nil {
			return fail(err)
		}
		decs.Decisions, changes = all, c
	}
	asked = len(changes)

	// Show the decision in findings.json now, not at the next scan.
	if doc != nil {
		for i := range doc.Findings {
			f := &doc.Findings[i]
			if f.Decision != nil {
				f.Decision = nil
				if f.State == "muted" || f.State == "accepted" {
					f.State = "open"
				}
			}
		}
		var more []decisions.Change
		decs.Decisions, more = decisions.Apply(decs.Decisions, doc.Findings, doc.Sites, state.Identities, nil, now, today)
		changes = append(changes, more...)
		doc = findings.Build(findings.Document{
			EngineVersion: doc.EngineVersion, Scan: doc.Scan, Advisories: doc.Advisories, BaselineAt: doc.BaselineAt,
			Packages: doc.Summary.Packages, Sites: doc.Sites, NotVerifiable: doc.NotVerifiable,
		}, doc.Findings, now)
		doc.GeneratedAt = now
	}
	sum, err := decisions.Save(st, decs, now)
	if err != nil {
		return fail(err)
	}
	if doc != nil {
		if err := findings.Write(st, doc); err != nil {
			return fail(err)
		}
	}
	if state.Kind != "" {
		state.DecisionsSHA256 = sum
		if err := st.WriteJSON(store.StateFile, state); err != nil {
			return fail(err)
		}
	}
	for i, c := range changes {
		d := c.Decision
		line := contract.Activity{
			Header: contract.Header{Kind: contract.KindActivity, SchemaVersion: contract.Versions[contract.KindActivity]},
			At:     now.UTC(), Run: run, Type: "decision", Decision: &d, Change: c.Change,
		}
		if i < asked {
			line.Origin = &origin
		}
		if err := st.AppendActivity(today, line); err != nil {
			return fail(err)
		}
	}

	for _, c := range changes {
		if c.Change != "created" {
			fmt.Fprintf(stdout, "%s %s\n", c.Decision.ID, c.Change)
			continue
		}
		d := c.Decision
		what := d.Target.Finding
		if d.Target.Repo != nil {
			what = d.Target.Repo.Path
		}
		verb := "muted until " + d.Until
		if d.Action == decisions.AcceptRisk {
			verb = "risk accepted"
		}
		fmt.Fprint(stdout, wrap.Text(d.ID+": ", what+" "+verb, 2))
		if d.Status == decisions.PendingConfirmation {
			fmt.Fprint(stdout, wrap.Text("", "Waiting for confirmation in the HeedGuard app: a malicious or KEV finding is not muted until then.", 2))
		}
	}
	if targetF != nil && targetF.Level == level.Urgent {
		name := targetF.Package
		if name == "" {
			name = targetF.Check
		}
		body := fmt.Sprintf("%s (%s) was muted until %s from the command line. Reason: %s", name, targetF.ID, *until, strings.TrimSpace(*reason))
		// The app says it in the user's language; without it, osascript.
		err := errNoApp
		for _, c := range changes {
			if c.Change == "created" {
				err = appNotify("--notify-muted", c.Decision.ID)
			}
		}
		if errors.Is(err, errNoApp) {
			err = notify("HeedGuard: urgent finding muted", body)
		}
		if err != nil {
			fmt.Fprintln(stderr, "heedguard mute: notification:", err)
		}
	}
	return ExitOK
}

// findFinding resolves an ID, an absorbed ID or a unique prefix. Case and
// the "F-" prefix are optional.
func findFinding(fs []contract.Finding, ids []contract.Identity, arg string) (*contract.Finding, error) {
	q := strings.ToUpper(strings.TrimSpace(arg))
	if !strings.HasPrefix(q, "F-") {
		q = "F-" + q
	}
	if c := identity.Canonical(ids, q); c != "" {
		q = c
	}
	var hits []int
	for i := range fs {
		if fs[i].ID == q {
			return &fs[i], nil
		}
		if strings.HasPrefix(fs[i].ID, q) {
			hits = append(hits, i)
		}
	}
	switch len(hits) {
	case 0:
		return nil, fmt.Errorf("no finding %s", arg)
	case 1:
		return &fs[hits[0]], nil
	}
	return nil, fmt.Errorf("%s matches %d findings: give more characters", arg, len(hits))
}

// osascriptNotify shows a system notification. Title and body go as
// arguments of the script, never inside its text.
func osascriptNotify(title, body string) error {
	return exec.Command("/usr/bin/osascript",
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		title, body).Run()
}
