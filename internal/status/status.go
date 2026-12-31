// Package status turns findings.json into the exit code and the readable
// output of `heedguard status`.
package status

import (
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/version"
	"github.com/heedguard/heedguard/internal/wrap"
)

// Exit codes of status.
const (
	OK            = 0
	Warnings      = 1
	Urgent        = 2
	Error         = 3
	Stale         = 4
	NotVerifiable = 5
)

// Staleness limits.
const (
	ScanMaxAge       = 48 * time.Hour
	AdvisoriesMaxAge = 24 * time.Hour
)

// IsStale says whether the data is too old to trust at now: no scan yet, a
// scan over 48 h old or advisories over 24 h old.
func IsStale(f *contract.Findings, now time.Time) bool {
	if f == nil || f.Scan.FinishedAt.IsZero() || now.Sub(f.Scan.FinishedAt) > ScanMaxAge {
		return true
	}
	return f.Advisories.UpdatedAt.IsZero() || now.Sub(f.Advisories.UpdatedAt) > AdvisoriesMaxAge
}

// Code is the exit code for a findings file (nil: no scan yet), with the
// icon's precedence: urgent, then stale, then warnings, then, with strict,
// not verifiable. Errors (3) are the caller's.
func Code(f *contract.Findings, now time.Time, strict bool) int {
	switch {
	case f != nil && f.Summary.Verdict == "urgent":
		return Urgent
	case IsStale(f, now):
		return Stale
	case f.Summary.Verdict == "warning":
		return Warnings
	case strict && len(f.NotVerifiable) > 0:
		return NotVerifiable
	}
	return OK
}

var messages = map[string]string{
	"none":             "No scan yet. Run: heedguard update && heedguard scan",
	"urgent":           "Urgent: %s",
	"warning":          "Needs attention: %s",
	"clear":            "All clear",
	"n_urgent":         "%d urgent",
	"n_warning":        "%d warnings",
	"n_warning_one":    "%d warning",
	"n_background":     "%d that do not move the icon",
	"n_test_data":      "%d in test data",
	"n_not_verifiable": "%d not verifiable",
	"n_info":           "%d informational",
	"n_muted":          "%d muted",
	"n_accepted":       "%d accepted",
	"n_resolved":       "%d resolved in 30 days",
	"scanned":          "Last scan %s · advisories %s · %d packages",
	"never":            "never",
	"stale":            "Data is out of date: what follows is the last known state. Run: heedguard update && heedguard scan",
	"server_error":     "Not read %s since %s: %s",
	"fix":              "fix",
	"remove":           "remove it",
	"fix_new":          "upgrade",
	"run_on":           "run it on %s",
	"no_command":       "no command: %s",
	"no_command_same":  "no command: same as %s",
	"used_by":          "used by: %s",
	"inside":           "installed in it: %s",
	"volta_projects":   "change volta.node in the package.json of: %s",
	"volta_tools":      "Volta tools that run on it, to install again: %s",
	"volta_leftover":   "left from before Volta managed pnpm, and still on it: %s",
	"volta_none":       "nothing found that asks Volta for this version",
	"nv":               "Not verifiable: %d (heedguard status --json lists them)",
	"more":             "… and %d more",
	"also":             "also in %s",
	"pending":          "pending confirmation in the app",
	"new_release":      "HeedGuard %s is available",
	"withdrawn":        "release withdrawn: do not use it",
	"alma":             "AlmaLinux advisory, same RHEL fix",
	"info_hint":        "%d more open findings that do not move the icon (informational, known before the first scan, in inactive repos or in test data): heedguard status --json lists them",
}

// counts are the headline's urgent and warning counts, as the app's
// verdict has them: the open findings that move the icon. The
// open urgents and warnings that do not (known before the first scan, or in
// inactive repos) are counted apart, so the two never disagree, and so
// are those only in test data, of any level.
type counts struct{ urgent, warning, background, testData, testInfo, joinedInfo int }

// Rows joins the findings that are one advisory in several packages of a
// server: a distribution publishes one per source package, and there is a
// finding for each package built from it (vim, vim-common, xxd). They are
// joined when they say the same: level, versions and fix. Each finding keeps
// its ID and its decisions. The app counts and shows the same rows
// (Row.joined).
func Rows(fs []contract.Finding) [][]contract.Finding {
	var out [][]contract.Finding
	place := map[string]int{}
	for _, f := range fs {
		server := len(f.Locations) > 0 && !slices.ContainsFunc(f.Locations, func(l contract.Location) bool {
			return l.Machine == "local" || l.Machine != f.Locations[0].Machine
		})
		if f.Kind != "advisory" || f.State != "open" || !server || len(f.Advisories) == 0 {
			out = append(out, []contract.Finding{f})
			continue
		}
		var ids, versions, fixed []string
		hasCommand := false
		for _, a := range f.Advisories {
			ids = append(ids, a.ID)
		}
		slices.Sort(ids)
		for _, l := range f.Locations {
			if !slices.Contains(versions, l.Version) {
				versions = append(versions, l.Version)
			}
			if !slices.Contains(fixed, l.Fixed) {
				fixed = append(fixed, l.Fixed)
			}
			hasCommand = hasCommand || l.Command != nil
		}
		fixStatus := ""
		if f.Fix != nil {
			fixStatus = f.Fix.Status
		}
		same := fmt.Sprintf("%q %q %t %t %q %q %q %q %t", f.Locations[0].Machine, f.Level, f.CountsForIcon,
			slices.Contains(f.LevelReasons, level.ReasonTestData), ids, versions, fixed, fixStatus, hasCommand)
		if i, ok := place[same]; ok {
			out[i] = append(out[i], f)
			continue
		}
		place[same] = len(out)
		out = append(out, []contract.Finding{f})
	}
	return out
}

func headline(f *contract.Findings) counts {
	var c counts
	for _, row := range Rows(f.Findings) {
		fd := row[0]
		if fd.State != "open" && !(fd.Decision != nil && fd.Decision.PendingConfirmation) || level.NewRelease(&fd) {
			continue
		}
		switch {
		case slices.Contains(fd.LevelReasons, level.ReasonTestData):
			if fd.State == "open" {
				c.testData++
				if fd.Level == level.Info {
					c.testInfo++
				}
			}
		case fd.Level != level.Urgent && fd.Level != level.Warning:
			c.joinedInfo += len(row) - 1
		case !fd.CountsForIcon:
			if fd.State == "open" {
				c.background++
			}
		case fd.Level == level.Urgent:
			c.urgent++
		default:
			c.warning++
		}
	}
	return c
}

// ShortID is the finding ID cut to 6 characters after "F-": the CLI
// accepts any unique prefix of at least 4.
func ShortID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// Print writes the readable status: the verdict, when the data was read,
// and the open findings that count for the icon, by site.
func Print(w io.Writer, f *contract.Findings, now time.Time, home string) {
	m := messages
	if f == nil {
		fmt.Fprintln(w, m["none"])
		return
	}
	c := f.Summary.Counts
	h := headline(f)
	var parts []string
	for _, p := range []struct {
		key string
		n   int
	}{{"n_urgent", h.urgent}, {"n_warning", h.warning}, {"n_background", h.background}, {"n_info", c.Info - h.testInfo - h.joinedInfo}, {"n_test_data", h.testData},
		{"n_not_verifiable", len(f.NotVerifiable)}, {"n_muted", c.Muted}, {"n_accepted", c.Accepted}, {"n_resolved", c.Resolved}} {
		if p.n > 0 {
			key := p.key
			if p.n == 1 && m[key+"_one"] != "" {
				key += "_one"
			}
			parts = append(parts, fmt.Sprintf(m[key], p.n))
		}
	}
	counts := strings.Join(parts, " · ")
	// Every line goes through wrap, so that the output fits in 80 columns.
	say := func(first, text string, hang int) { fmt.Fprint(w, wrap.Text(first, text, hang)) }
	switch f.Summary.Verdict {
	case "urgent":
		say("", fmt.Sprintf(m["urgent"], counts), 2)
	case "warning":
		say("", fmt.Sprintf(m["warning"], counts), 2)
	default:
		if counts != "" {
			say("", m["clear"]+" · "+counts, 2)
		} else {
			say("", m["clear"], 2)
		}
	}
	when := func(t time.Time) string {
		if t.IsZero() {
			return m["never"]
		}
		return t.Local().Format("2006-01-02 15:04")
	}
	say("", fmt.Sprintf(m["scanned"], when(f.Scan.FinishedAt), when(f.Advisories.UpdatedAt), f.Summary.Packages), 2)
	if IsStale(f, now) {
		say("", m["stale"], 2)
	}
	// Servers not read in this scan, with why.
	for _, mc := range f.Scan.Machines {
		if mc.Kind != "server" || mc.Status == "ok" {
			continue
		}
		// scanned_at is its last full read, or its first failed one.
		say("", fmt.Sprintf(m["server_error"], mc.Name, when(mc.ScannedAt), mc.Error), 2)
	}

	// A newer HeedGuard is no finding of the user's: a line of its own.
	for _, fd := range f.Findings {
		// Just upgraded, the file is still the old engine's.
		if fd.State != "open" || !level.NewRelease(&fd) || len(fd.Locations) == 0 || fd.Locations[0].Latest == version.Version {
			continue
		}
		l := fd.Locations[0]
		say("", fmt.Sprintf(m["new_release"], l.Latest), 2)
		if l.Command != nil {
			fmt.Fprint(w, command("  "+m["fix_new"]+": ", l.Command, 4))
		} else if l.CommandUnavailable != "" {
			say("  ", l.CommandUnavailable, 4)
		}
	}

	sites := map[string]contract.Site{}
	for _, s := range f.Sites {
		sites[s.ID] = s
	}
	bySite := map[string][]contract.Finding{}
	var quiet []contract.Finding
	for _, fd := range f.Findings {
		if fd.State != "open" && !(fd.Decision != nil && fd.Decision.PendingConfirmation) {
			continue
		}
		if level.NewRelease(&fd) {
			continue
		}
		if !fd.CountsForIcon {
			if fd.State == "open" {
				quiet = append(quiet, fd)
			}
			continue
		}
		site := ""
		if len(fd.Locations) > 0 {
			site = fd.Locations[0].Site
		}
		bySite[site] = append(bySite[site], fd)
	}
	ids := make([]string, 0, len(bySite))
	for id := range bySite {
		ids = append(ids, id)
	}
	worst := func(fs []contract.Finding) int {
		r := 99
		for _, f := range fs {
			r = min(r, level.Rank(f.Level))
		}
		return r
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := bySite[ids[i]], bySite[ids[j]]
		if worst(a) != worst(b) {
			return worst(a) < worst(b)
		}
		return sites[ids[i]].Path < sites[ids[j]].Path
	})
	for _, id := range ids {
		fs := bySite[id]
		sort.SliceStable(fs, func(i, j int) bool { return level.Rank(fs[i].Level) < level.Rank(fs[j].Level) })
		s := sites[id]
		fmt.Fprintln(w)
		fixLabel := m["fix"]
		if s.Kind == "server" {
			say(s.Kind+" ", s.Name+" ("+s.Path+")", 4)
			fixLabel = fmt.Sprintf(m["run_on"], s.Name)
		} else {
			say(s.Kind+" ", shorten(s.Path, home), 4)
		}
		if s.Command != nil {
			fmt.Fprint(w, command("  "+fixLabel+": ", s.Command, 6))
		}
		// What repeats in every finding of the site is said once.
		said := map[string]string{} // reason: the finding that gave it
		usersSaid := false
		unneededSaid := ""
		rows := Rows(fs)
		for i, row := range rows {
			fd := row[0]
			if i == 20 {
				say("  ", fmt.Sprintf(m["more"], len(rows)-20), 4)
				break
			}
			ver := ""
			if len(fd.Locations) > 0 {
				ver = fd.Locations[0].Version
			}
			adv := ""
			if len(fd.Aliases) > 0 {
				adv = pickAlias(fd.Aliases)
			}
			if slices.Contains(fd.LevelReasons, level.ReasonWithdrawnRelease) {
				adv = m["withdrawn"]
			}
			head := fmt.Sprintf("  %-7s %s  ", strings.ToUpper(fd.Level), ShortID(fd.ID))
			rest := fmt.Sprintf("%s %s  %s", fd.Package, ver, adv)
			if fromAlma(fd) {
				rest += "  (" + m["alma"] + ")"
			}
			if fd.Decision != nil && fd.Decision.PendingConfirmation {
				rest += "  (" + m["pending"] + ")"
			}
			say(head, strings.TrimRight(rest, " "), 10)
			if len(row) > 1 {
				var others []string
				for _, o := range row[1:] {
					others = append(others, o.Package+" ("+ShortID(o.ID)+")")
				}
				say("          ", fmt.Sprintf(m["also"], strings.Join(others, ", ")), 12)
			}
			if len(fd.Locations) > 0 {
				for _, t := range []string{Named(fd.Locations[0]), Installed(fd.Locations[0])} {
					if t != "" {
						say("          ", t, 12)
					}
				}
			}
			if s.Command == nil && len(fd.Locations) > 0 {
				if cmd := fd.Locations[0].Command; cmd != nil {
					fmt.Fprint(w, command("          "+m["fix"]+": ", cmd, 12))
					if n := fd.Locations[0].CommandNote; n != "" {
						say("          ", n, 12)
					}
				} else if why := fd.Locations[0].CommandUnavailable; why != "" {
					if first := said[why]; first != "" {
						say("          ", fmt.Sprintf(m["no_command_same"], first), 12)
					} else {
						say("          ", fmt.Sprintf(m["no_command"], why), 12)
						said[why] = ShortID(fd.ID)
					}
					if !usersSaid {
						for _, line := range Users(fd.Locations[0], home) {
							say("          ", line, 12)
							usersSaid = true
						}
					}
				}
			}
			// The other way out, once per site: every finding of a formula
			// or a runtime has the same one.
			if len(fd.Locations) > 0 {
				if u := fd.Locations[0].Unneeded; u != nil && u.Text != unneededSaid {
					say("          ", u.Text, 12)
					if u.Command != nil {
						fmt.Fprint(w, command("          "+m["remove"]+": ", u.Command, 12))
					}
					unneededSaid = u.Text
				}
			}
		}
	}
	if info := len(Rows(quiet)); info > 0 {
		fmt.Fprintln(w)
		say("", fmt.Sprintf(m["info_hint"], info), 2)
	}
	if n := len(f.NotVerifiable); n > 0 {
		fmt.Fprintln(w)
		say("", fmt.Sprintf(m["nv"], n), 2)
	}
}

// Users says, a line each, what a runtime's removal would break or delete,
// or what brings it back: the virtual environments that run on it, the
// packages inside, and the projects and tools that ask Volta for it. At most
// five of each, and ten projects, which are the ones to change.
func Users(l contract.Location, home string) []string {
	by := map[string][]string{}
	for _, p := range l.PinnedBy {
		switch p.Kind {
		case contract.PinPythonEnv, inventory.PinVoltaProject:
			by[p.Kind] = append(by[p.Kind], shorten(p.Path, home))
		case contract.PinRuntimePackage, inventory.PinVoltaTool, inventory.PinVoltaLeftover:
			by[p.Kind] = append(by[p.Kind], strings.TrimSpace(p.Name+" "+p.Version))
		}
	}
	var out []string
	for _, k := range []struct {
		kind, label string
		most        int
	}{
		{contract.PinPythonEnv, "used_by", 5}, {contract.PinRuntimePackage, "inside", 5},
		{inventory.PinVoltaProject, "volta_projects", 10}, {inventory.PinVoltaTool, "volta_tools", 5},
		{inventory.PinVoltaLeftover, "volta_leftover", 5},
	} {
		names := by[k.kind]
		if len(names) == 0 {
			continue
		}
		if n := len(names) - k.most; n > 0 {
			names = append(names[:k.most:k.most], fmt.Sprintf("+%d", n))
		}
		out = append(out, fmt.Sprintf(messages[k.label], strings.Join(names, ", ")))
	}
	// Its steps say to move what uses it: say so when there is nothing.
	if len(out) == 0 && slices.ContainsFunc(l.UnavailableReasons, func(r contract.Reason) bool { return r.Code == "volta_steps" }) {
		out = append(out, messages["volta_none"])
	}
	return out
}

// command prints a fix whole: a shell command with backslash continuations,
// a text to paste into a file wrapped only at its spaces.
func command(first string, c *contract.Command, hang int) string {
	if fix.IsShell(c.Template) {
		return wrap.Shell(first, c.Text, hang)
	}
	return wrap.Paste(first, c.Text, hang)
}

// fromAlma reports whether every advisory of a finding is AlmaLinux's,
// taken for a Rocky Linux package Rocky published none for.
func fromAlma(fd contract.Finding) bool {
	for _, a := range fd.Advisories {
		if a.Source != advisories.BackfillSource {
			return false
		}
	}
	return len(fd.Advisories) > 0
}

// pickAlias shows a CVE when the group has one, else the first ID, with
// Homebrew's own last: they repeat the package and the advisory's ID.
func pickAlias(aliases []string) string {
	for _, a := range aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	for _, a := range aliases {
		if !strings.HasPrefix(a, "BREW-") {
			return a
		}
	}
	return aliases[0]
}

func shorten(p, home string) string {
	if home != "" && (p == home || strings.HasPrefix(p, home+string(filepath.Separator))) {
		return "~" + p[len(home):]
	}
	return p
}

// Fix prints a fix command as Print does, for other subcommands.
func Fix(first string, c *contract.Command, hang int) string { return command(first, c, hang) }

// Shorten writes a path under home with ~.
func Shorten(p, home string) string { return shorten(p, home) }

// Alias picks the alias to show for a group, as Print does.
func Alias(aliases []string) string {
	if len(aliases) == 0 {
		return ""
	}
	return pickAlias(aliases)
}

// Installed says what is known of a malicious package's copy here, or "".
func Installed(l contract.Location) string {
	switch l.Install {
	case contract.InstallAbsent:
		return "no copy is installed in the project, only the lockfile names it: do not install it. If you never did here, there is nothing to rotate"
	case contract.InstallScript:
		return "it has an install script, which may have run when it was installed: rotate the credentials this machine can reach"
	}
	return ""
}

// Named says that a malware report does not list the installed version, or
// "" when it does.
func Named(l contract.Location) string {
	if len(l.NamedVersions) == 0 {
		return ""
	}
	list := strings.Join(l.NamedVersions, ", ")
	if l.MoreNamed > 0 {
		list += fmt.Sprintf(" and %d more", l.MoreNamed)
	}
	return fmt.Sprintf("the advisory names %s, not %s, but it also says that every version is affected: treat it as malicious until you have checked", list, l.Version)
}
