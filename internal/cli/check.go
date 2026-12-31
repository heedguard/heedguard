package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/scan"
	"github.com/heedguard/heedguard/internal/status"
	"github.com/heedguard/heedguard/internal/version"
	"github.com/heedguard/heedguard/internal/wrap"
)

// maxQuery is the longest argument check takes: npm's limit on a package
// name, more than any advisory ID needs.
const maxQuery = 214

var advisoryIDRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{1,15}(-[A-Za-z0-9._:]{1,40}){1,4}$`)

var errQuery = errors.New("not an advisory ID or ecosystem/package")

// parseQuery validates the argument of check: an
// advisory ID or alias, or ecosystem/package with a known ecosystem.
func parseQuery(arg string) (contract.CheckQuery, error) {
	if arg == "" || len(arg) > maxQuery || !utf8.ValidString(arg) {
		return contract.CheckQuery{}, errQuery
	}
	for _, r := range arg {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == '\\' || r == '"' || r == '\'' || r == '`' || !unicode.IsPrint(r) {
			return contract.CheckQuery{}, errQuery
		}
	}
	eco, name, ok := strings.Cut(arg, "/")
	if !ok {
		if !advisoryIDRe.MatchString(arg) {
			return contract.CheckQuery{}, errQuery
		}
		return contract.CheckQuery{Type: "advisory", Advisory: arg}, nil
	}
	i := slices.IndexFunc(advisories.Known(), func(k string) bool { return strings.EqualFold(k, eco) })
	if i < 0 {
		return contract.CheckQuery{}, fmt.Errorf("unknown ecosystem (known: %s)", strings.Join(advisories.Known(), ", "))
	}
	if name == "" || strings.HasPrefix(name, "-") || strings.HasSuffix(name, "/") {
		return contract.CheckQuery{}, errQuery
	}
	return contract.CheckQuery{Type: "package", Ecosystem: advisories.Known()[i], Package: name}, nil
}

// checkCmd answers whether an advisory or a package affects this machine,
// from findings.json, the last scan's inventory and the local copy of
// advisories, without the network. The exit codes are
// status's, over the findings it cites.
func checkCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print the answer as JSON")
	strict := fs.Bool("strict", false, "exit 5 when the package's advisories could not be checked and nothing else applies")
	if err := fs.Parse(args); err != nil {
		return status.Error
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: heedguard check [--json] [--strict] <advisory ID | ecosystem/package>")
		return status.Error
	}
	q, err := parseQuery(fs.Arg(0))
	if err != nil {
		// The argument is not echoed: it may hold anything.
		fmt.Fprintln(stderr, "heedguard check:", err)
		return status.Error
	}
	st, err := openStore()
	if err != nil {
		fmt.Fprintln(stderr, "heedguard check:", err)
		return status.Error
	}
	f, err := findings.Read(st)
	if err != nil {
		fmt.Fprintln(stderr, "heedguard check:", err)
		return status.Error
	}
	now := clock()
	out := contract.Check{
		Header:        contract.Header{Kind: contract.KindCheck, SchemaVersion: contract.Versions[contract.KindCheck]},
		EngineVersion: version.Version, Query: q, Stale: status.IsStale(f, now),
		Records: []contract.CheckRecord{}, Installed: []contract.CheckInstall{}, Findings: []contract.Finding{},
		NotVerifiable: []contract.NotVerifiable{},
	}
	if f != nil {
		out.ScanAt, out.AdvisoriesAt = f.Scan.FinishedAt, f.Advisories.UpdatedAt
		for _, x := range f.Findings {
			if cites(x, q) {
				out.Findings = append(out.Findings, x)
			}
		}
	}
	switch q.Type {
	case "advisory":
		out.Known = len(out.Findings) > 0
		cfg, err := config.Load(st)
		if err != nil {
			fmt.Fprintln(stderr, "heedguard check:", err)
			return status.Error
		}
		ev, err := gather(st.Paths.Cache, q.Advisory, f, cfg.Servers)
		if err != nil {
			fmt.Fprintln(stderr, "heedguard check:", err)
			return status.Error
		}
		for _, r := range ev.found {
			cr := contract.CheckRecord{ID: r.Record.ID, Ecosystem: r.Ecosystem, Packages: []string{}, Withdrawn: r.Record.Withdrawn != nil}
			for _, a := range r.Record.Affected {
				if a.Package.Ecosystem == r.Ecosystem && !slices.Contains(cr.Packages, a.Package.Name) {
					cr.Packages = append(cr.Packages, a.Package.Name)
				}
			}
			out.Records = append(out.Records, cr)
		}
		out.Known = out.Known || len(out.Records) > 0
		a := answer(out, ev)
		if a.Reason == "not_in_copy" && cveRe.MatchString(q.Advisory) {
			if a.Reason, out.CVE, err = lookUpCVE(st.Paths.Cache, q.Advisory, cfg.Checks.AllCVEs); err != nil {
				fmt.Fprintln(stderr, "heedguard check:", err)
				return status.Error
			}
		}
		out.Answer = &a
	case "package":
		if f != nil {
			in, err := scan.LoadScoped(st.Paths.Cache, scan.PackageScope(q.Ecosystem, q.Package))
			if err != nil {
				fmt.Fprintln(stderr, "heedguard check:", err)
				return status.Error
			}
			key := advisories.Normalize(q.Ecosystem, q.Package)
			if in != nil {
				for _, p := range in.Packages {
					if p.Ecosystem == q.Ecosystem && advisories.Normalize(p.Ecosystem, p.Name) == key {
						out.Installed = append(out.Installed, contract.CheckInstall{Machine: in.Machine, Version: p.Version, Path: p.Path})
					}
				}
			}
			for _, nv := range f.NotVerifiable {
				if nv.Check == "advisories:"+q.Ecosystem && len(out.Installed) > 0 {
					out.NotVerifiable = append(out.NotVerifiable, nv)
				}
			}
		}
	}
	code := checkCode(out, f == nil, *strict)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "heedguard check:", err)
			return status.Error
		}
		return code
	}
	home, _ := os.UserHomeDir()
	printCheck(stdout, out, f == nil, home)
	return code
}

var cveRe = regexp.MustCompile(`^(?i:CVE)-[0-9]{4}-[0-9]{4,7}$`)

// lookUpCVE says what the list of every CVE has of one that no advisory of
// the copy names, and why there is no answer about this machine.
func lookUpCVE(cache, id string, on bool) (reason string, info *contract.CVEInfo, err error) {
	if !on {
		return "list_off", nil, nil
	}
	info, have, err := advisories.FindCVE(cache, id)
	switch {
	case err != nil:
		return "", nil, err
	case !have:
		return "no_list", nil, nil
	case info == nil:
		return "not_listed", nil, nil
	case info.Rejected:
		return "rejected", info, nil
	}
	return "not_covered", info, nil
}

// printCVE writes what is known of a CVE that cannot be checked.
func printCVE(say func(first, text string, hang int), id string, a contract.CheckAnswer, c *contract.CVEInfo) {
	m := checkMessages
	say("", m["cve_"+a.Reason], 2)
	if c != nil && !c.Rejected {
		if len(c.Products) == 0 {
			say("", m["cve_no_product"], 2)
		} else {
			say("", m["cve_about"], 2)
		}
		for _, p := range c.Products {
			line := strings.TrimSpace(p.Vendor + " " + p.Product)
			switch {
			case p.AllVersions:
				line += ": " + m["cve_all"]
			case len(p.Versions) > 0 && p.MoreVersions:
				line += ": " + strings.Join(p.Versions, "; ") + "; " + m["cve_others"]
			case len(p.Versions) > 0:
				line += ": " + strings.Join(p.Versions, "; ")
			}
			say("  ", line, 4)
		}
		if c.MoreProducts > 0 {
			say("  ", fmt.Sprintf(m["more"], c.MoreProducts), 4)
		}
		if c.Severity != "" {
			say("", fmt.Sprintf(m["cve_severity"], strings.ToLower(c.Severity), c.Score), 2)
		}
		if !c.Published.IsZero() {
			say("", fmt.Sprintf(m["cve_published"], c.Published.Format(time.DateOnly)), 2)
		}
	}
	say("", fmt.Sprintf(m["cve_link"], strings.ToUpper(id)), 2)
}

// cites says whether a finding is about the query: one of its advisories
// or aliases, or its package.
func cites(f contract.Finding, q contract.CheckQuery) bool {
	if q.Type == "package" {
		return f.Ecosystem == q.Ecosystem && advisories.Normalize(f.Ecosystem, f.Package) == advisories.Normalize(q.Ecosystem, q.Package)
	}
	eq := func(s string) bool { return strings.EqualFold(s, q.Advisory) }
	return slices.ContainsFunc(f.Aliases, eq) || slices.ContainsFunc(f.Advisories, func(a contract.AdvisoryRef) bool { return eq(a.ID) })
}

// checkCode is status's code over the cited findings: urgent, then stale
// (also no scan, or an advisory the local copy does not have), then
// warnings, then, with strict, not verifiable. An advisory never gives 0
// when the answer cannot say, nor when it affects a server without a fix
// published, which has no finding.
func checkCode(c contract.Check, noScan, strict bool) int {
	worst := ""
	for _, f := range c.Findings {
		if f.State != findings.Open || !f.CountsForIcon {
			continue
		}
		if worst == "" || level.Rank(f.Level) < level.Rank(worst) {
			worst = f.Level
		}
	}
	switch {
	case worst == level.Urgent:
		return status.Urgent
	case noScan || c.Stale || c.Query.Type == "advisory" && !c.Known ||
		c.Answer != nil && c.Answer.Result == contract.AnswerUndetermined:
		return status.Stale
	case worst == level.Warning, c.Answer != nil && c.Answer.Reason == "no_fix":
		return status.Warnings
	case strict && len(c.NotVerifiable) > 0:
		return status.NotVerifiable
	}
	return status.OK
}

var checkMessages = map[string]string{
	"read":                  "Last scan %s · advisories %s",
	"never":                 "never",
	"stale":                 "Data is out of date: this is the last known state. Run: heedguard update && heedguard scan",
	"no_scan":               "No scan yet. Run: heedguard update && heedguard scan",
	"affects":               "It affects you: %d open findings.",
	"affects1":              "It affects you: 1 open finding.",
	"answer_no_fix":         "It affects %s, and its distribution has not published a fix yet, so there is no finding:",
	"answer_muted":          "It affects you, and you muted it or accepted its risk.",
	"answer_resolved":       "It does not affect you: it did, and the last scan found it fixed.",
	"answer_version":        "It does not affect you: what you have installed is not in an affected version:",
	"answer_not_installed":  "It does not affect you: nothing it names is installed.",
	"answer_withdrawn":      "It does not affect you: the advisory was withdrawn.",
	"answer_only_fixed":     "%s: its distribution only publishes advisories that have a fix, and not this one, so a pending one would not show.",
	"answer_no_scan":        "Known, but there is no scan to check it against. Run: heedguard scan",
	"answer_stale":          "Known, but the data is out of date: this cannot say whether it affects you.",
	"answer_not_read":       "Known, and it affects nothing that could be read, but the last scan did not read %s: this cannot say it does not affect you.",
	"answer_not_verifiable": "Known, and it affects nothing that could be checked, but part of the software of %s could not be: this cannot say it does not affect you. heedguard status --json lists why.",
	"answer_not_comparable": "Known, but its versions cannot be compared with yours on %s: this cannot say whether it affects you.",
	"answer_pending_scan":   "Known since the last scan, and %s may be affected. Run: heedguard scan",
	"records":               "The local copy has it as:",
	"this_mac":              "this Mac",
	"unknown":               "The local copy of advisories does not have it: this cannot say it does not affect you. Run: heedguard update",
	"cve_not_covered":       "HeedGuard cannot check whether it affects you: none of the advisories it matches with your software names it.",
	"cve_about":             "The CVE exists, and is about:",
	"cve_no_product":        "The CVE exists, but its record names no product.",
	"cve_rejected":          "The CVE was rejected: it was withdrawn, or it repeats another one. The official record says why.",
	"cve_not_listed":        "The list of CVEs does not have it: it does not exist, or it is too recent. This cannot say it does not affect you. Run: heedguard update",
	"cve_no_list":           "The local copy of advisories does not have it, and the list of every CVE is not downloaded yet: this cannot say it does not affect you. It downloads by itself on power; to do it now, run: heedguard update --cves",
	"cve_list_off":          "The local copy of advisories does not have it: this cannot say it does not affect you. The list of every CVE is off; turn it on with: heedguard config set checks.all_cves true",
	"cve_all":               "every version",
	"cve_others":            "and others",
	"cve_severity":          "Severity: %s (CVSS %.1f)",
	"cve_published":         "Published: %s",
	"cve_link":              "Official record: https://www.cve.org/CVERecord?id=%s",
	"installed":             "Installed, as of the last scan:",
	"not_installed":         "Not installed, as of the last scan.",
	"clear":                 "No finding for this package.",
	"nv":                    "Its advisories could not be checked: %s",
	"withdrawn":             "withdrawn",
	"fix":                   "fix",
	"remove":                "remove it",
	"no_command":            "no command: %s",
	"more":                  "… and %d more",
}

// printAnswer says an answer that is not an open finding.
func printAnswer(say func(first, text string, hang int), a contract.CheckAnswer) {
	m := checkMessages
	names := make([]string, len(a.Machines))
	for i, x := range a.Machines {
		if names[i] = x; x == scan.Local {
			names[i] = m["this_mac"]
		}
	}
	on := strings.Join(names, ", ")
	text := m["answer_"+a.Reason]
	if strings.Contains(text, "%s") {
		text = fmt.Sprintf(text, on)
	}
	say("", text, 2)
	for _, p := range a.Installed {
		where := p.Machine
		if where == scan.Local {
			where = m["this_mac"]
		}
		say("  ", fmt.Sprintf("%s %s %s (%s)", p.Ecosystem, p.Package, p.Version, where), 4)
	}
	for _, s := range a.OnlyFixed {
		say("", fmt.Sprintf(m["answer_only_fixed"], s), 2)
	}
}

func printCheck(w io.Writer, c contract.Check, noScan bool, home string) {
	m := checkMessages
	say := func(first, text string, hang int) { fmt.Fprint(w, wrap.Text(first, text, hang)) }
	title := c.Query.Advisory
	if c.Query.Type == "package" {
		title = c.Query.Ecosystem + "/" + c.Query.Package
	}
	say("", title, 2)
	if noScan {
		say("", m["no_scan"], 2)
		if c.Answer != nil && m["cve_"+c.Answer.Reason] != "" {
			fmt.Fprintln(w)
			printCVE(say, c.Query.Advisory, *c.Answer, c.CVE)
		}
		return
	}
	when := func(t time.Time) string {
		if t.IsZero() {
			return m["never"]
		}
		return t.Local().Format("2006-01-02 15:04")
	}
	say("", fmt.Sprintf(m["read"], when(c.ScanAt), when(c.AdvisoriesAt)), 2)
	if c.Stale {
		say("", m["stale"], 2)
	}
	fmt.Fprintln(w)

	open := 0
	for _, f := range c.Findings {
		if f.State == findings.Open {
			open++
		}
	}
	switch {
	case open == 1:
		say("", m["affects1"], 2)
	case open > 1:
		say("", fmt.Sprintf(m["affects"], open), 2)
	case c.Answer != nil && c.Known:
		printAnswer(say, *c.Answer)
		if len(c.Findings) > 0 || len(c.Records) == 0 {
			break
		}
		say("", m["records"], 2)
		for _, r := range c.Records {
			line := r.Ecosystem + " " + r.ID
			if len(r.Packages) > 0 {
				line += ": " + strings.Join(r.Packages, ", ")
			}
			if r.Withdrawn {
				line += " (" + m["withdrawn"] + ")"
			}
			say("  ", line, 4)
		}
	case c.Answer != nil && m["cve_"+c.Answer.Reason] != "":
		printCVE(say, c.Query.Advisory, *c.Answer, c.CVE)
	case c.Query.Type == "advisory":
		say("", m["unknown"], 2)
	case len(c.Installed) > 0:
		say("", m["clear"], 2)
	}

	if c.Query.Type == "package" {
		if len(c.Installed) == 0 {
			say("", m["not_installed"], 2)
		} else {
			say("", m["installed"], 2)
			for i, p := range c.Installed {
				if i == 20 {
					say("  ", fmt.Sprintf(m["more"], len(c.Installed)-20), 4)
					break
				}
				say("  "+p.Version+"  ", status.Shorten(p.Path, home), 4)
			}
		}
		for _, nv := range c.NotVerifiable {
			say("", fmt.Sprintf(m["nv"], nv.Reason), 2)
		}
	}

	for _, f := range c.Findings {
		fmt.Fprintln(w)
		name := f.Package
		if f.Kind == "posture" {
			name = f.Check
		}
		head := fmt.Sprintf("%-7s %s  ", strings.ToUpper(f.Level), status.ShortID(f.ID))
		rest := strings.TrimSpace(fmt.Sprintf("%s %s  %s  [%s]", f.Ecosystem, name, status.Alias(f.Aliases), f.State))
		say(head, rest, 8)
		for i, l := range f.Locations {
			if i == 10 {
				say("    ", fmt.Sprintf(m["more"], len(f.Locations)-10), 6)
				break
			}
			say("    "+l.Version+"  ", status.Shorten(l.Path, home), 6)
			for _, t := range []string{status.Named(l), status.Installed(l)} {
				if t != "" {
					say("      ", t, 8)
				}
			}
			if l.Command != nil {
				fmt.Fprint(w, status.Fix("      "+m["fix"]+": ", l.Command, 8))
				if l.CommandNote != "" {
					say("      ", l.CommandNote, 8)
				}
			} else if l.CommandUnavailable != "" {
				say("      ", fmt.Sprintf(m["no_command"], l.CommandUnavailable), 8)
				for _, line := range status.Users(l, home) {
					say("      ", line, 8)
				}
			}
			if u := l.Unneeded; u != nil {
				say("      ", u.Text, 8)
				if u.Command != nil {
					fmt.Fprint(w, status.Fix("      "+m["remove"]+": ", u.Command, 8))
				}
			}
		}
	}
}
