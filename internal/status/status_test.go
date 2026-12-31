package status

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/version"
	"github.com/heedguard/heedguard/internal/wrap"
)

func example(t *testing.T) *contract.Findings {
	t.Helper()
	b, err := os.ReadFile("../../testdata/contract/findings-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f contract.Findings
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return &f
}

// The example was scanned at 09:31 and its advisories updated at 09:14 on
// 2026-12-09.
var fresh = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func TestCode(t *testing.T) {
	cases := []struct {
		name    string
		verdict string
		nv      bool
		now     time.Time
		strict  bool
		want    int
	}{
		{"urgent", "urgent", true, fresh, false, Urgent},
		{"urgent wins over stale", "urgent", true, fresh.Add(72 * time.Hour), true, Urgent},
		{"warning", "warning", true, fresh, false, Warnings},
		{"stale wins over warning", "warning", true, fresh.Add(49 * time.Hour), false, Stale},
		{"advisories over 24 h", "warning", true, time.Date(2026, 12, 10, 9, 15, 0, 0, time.UTC), false, Stale},
		{"advisories just under 24 h", "clear", false, time.Date(2026, 12, 10, 9, 13, 0, 0, time.UTC), false, OK},
		{"clear", "clear", true, fresh, false, OK},
		{"clear strict with not verifiable", "clear", true, fresh, true, NotVerifiable},
		{"warning wins over strict", "warning", true, fresh, true, Warnings},
		{"clear strict, all verified", "clear", false, fresh, true, OK},
		{"stale wins over strict", "clear", true, fresh.Add(49 * time.Hour), true, Stale},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := example(t)
			f.Summary.Verdict = c.verdict
			if !c.nv {
				f.NotVerifiable = nil
			}
			if got := Code(f, c.now, c.strict); got != c.want {
				t.Errorf("Code = %d, want %d", got, c.want)
			}
		})
	}
	if got := Code(nil, fresh, true); got != Stale {
		t.Errorf("no scan: Code = %d, want %d", got, Stale)
	}
	f := example(t)
	f.Summary.Verdict = "clear"
	f.Advisories.UpdatedAt = time.Time{}
	if got := Code(f, fresh, false); got != Stale {
		t.Errorf("advisories never updated: Code = %d, want %d", got, Stale)
	}
}

func TestPrint(t *testing.T) {
	f := example(t)
	// The readable output is English whatever the locale.
	t.Setenv("LANG", "es_ES.UTF-8")
	var en bytes.Buffer
	Print(&en, f, fresh, "/Users/ana")
	for _, want := range []string{"Urgent: 2 urgent · 1 warning · ", "2 not verifiable", "Not verifiable: 2"} {
		if !strings.Contains(en.String(), want) {
			t.Errorf("English output lacks %q:\n%s", want, en.String())
		}
	}
	// Every open finding that moves the icon is listed with its short ID;
	// informational ones are only counted.
	for _, fd := range f.Findings {
		listed := strings.Contains(en.String(), ShortID(fd.ID))
		if want := fd.State == "open" && fd.CountsForIcon; listed != want {
			t.Errorf("%s (%s, counts %v) listed = %v", fd.ID, fd.State, fd.CountsForIcon, listed)
		}
	}
	if strings.Contains(en.String(), "out of date") {
		t.Error("fresh data reported as out of date")
	}
	var old bytes.Buffer
	Print(&old, f, fresh.Add(72*time.Hour), "")
	if !strings.Contains(old.String(), "out of date") {
		t.Errorf("stale data not reported:\n%s", old.String())
	}
	var none bytes.Buffer
	Print(&none, nil, fresh, "")
	if !strings.Contains(none.String(), "No scan yet") {
		t.Errorf("no scan: %q", none.String())
	}
}

// With long paths, package names and commands, the readable output fits in
// 80 columns, and every fix can be copied whole: the
// shell gets the same arguments from the wrapped lines.
func TestPrintFitsIn80Columns(t *testing.T) {
	f := example(t)
	deep := "/Users/ana/Developer/" + strings.Repeat("a-folder-with-a-long-name/", 6) + "app"
	pkg := "@an-organisation-with-a-long-name/a-package-with-an-even-longer-name-for-tests"
	long := "cd -- '" + deep + "' && npm install '" + pkg + "@4.17.21' 'minimist@1.2.8' 'semver@7.5.4'"
	var shells []string
	for i := range f.Sites {
		f.Sites[i].Path = deep
		if f.Sites[i].Command != nil {
			f.Sites[i].Command = &contract.Command{Template: "npm-install", Text: long}
			shells = append(shells, long)
		}
	}
	for i := range f.Findings {
		fd := &f.Findings[i]
		fd.Package = pkg
		for j := range fd.Locations {
			l := &fd.Locations[j]
			switch {
			case l.Command != nil && i%2 == 0:
				l.Command = &contract.Command{Template: "npm-install", Text: long}
				shells = append(shells, long)
			case l.Command != nil:
				// The JSON key alone fits in a line: one that does not is
				// printed whole (wrap.Paste).
				l.Command = &contract.Command{Template: fix.YarnResolutions, Text: `"resolutions": { "@an-org/a-package-with-a-long-name-for-tests": "4.17.21" }`}
			default:
				l.CommandUnavailable = strings.Repeat("a reason that goes on and on ", 5)
			}
		}
	}
	var b bytes.Buffer
	Print(&b, f, fresh.Add(72*time.Hour), "")
	out := b.String()
	for _, l := range strings.Split(out, "\n") {
		if n := len([]rune(l)); n > wrap.Width {
			t.Errorf("%d columns: %q", n, l)
		}
	}
	// Each fix block: from its label to the line with no continuation.
	label := "fix: "
	lines := strings.Split(out, "\n")
	found := 0
	for i := 0; i < len(lines); i++ {
		_, cmd, ok := strings.Cut(lines[i], label)
		if !ok || !strings.HasPrefix(cmd, "cd -- ") {
			continue
		}
		for strings.HasSuffix(lines[i], "\\") {
			i++
			cmd += "\n" + lines[i]
		}
		if found >= len(shells) {
			t.Fatalf("more commands than given:\n%s", out)
		}
		if have, want := argv(t, cmd), argv(t, shells[0]); have != want {
			t.Errorf("the copied command gives other arguments:\n%s", cmd)
		}
		found++
	}
	if found == 0 {
		t.Fatalf("no command printed:\n%s", out)
	}
}

func argv(t *testing.T, cmd string) string {
	t.Helper()
	cmd = regexp.MustCompile(`(^|\s)&&(\s|$)`).ReplaceAllString(cmd, "$1'&&'$2") // printed, not run
	out, err := exec.Command("/bin/sh", "-c", "a() { for x in \"$@\"; do printf '[%s]\\n' \"$x\"; done; }\na "+cmd).CombinedOutput()
	if err != nil {
		t.Fatalf("sh: %v\n%s", err, out)
	}
	return string(out)
}

// A finding backed only by AlmaLinux advisories says so; one Rocky has its
// own advisory for does not.
func TestFromAlma(t *testing.T) {
	ref := func(src string) contract.AdvisoryRef { return contract.AdvisoryRef{ID: "X", Source: src} }
	for _, c := range []struct {
		refs []contract.AdvisoryRef
		want bool
	}{
		{[]contract.AdvisoryRef{ref("almalinux")}, true},
		{[]contract.AdvisoryRef{ref("almalinux"), ref("osv")}, false},
		{nil, false},
	} {
		if got := fromAlma(contract.Finding{Advisories: c.refs}); got != c.want {
			t.Errorf("%v: %v, want %v", c.refs, got, c.want)
		}
	}
}

// The headline counts what the app's verdict counts: open warnings that do
// not move the icon go apart, not into "warnings".
func TestHeadlineSeparatesWhatDoesNotMoveTheIcon(t *testing.T) {
	f := example(t)
	for i := range f.Findings {
		if f.Findings[i].State == "open" && f.Findings[i].Level == "warning" {
			f.Findings[i].CountsForIcon = false
		}
	}
	var b bytes.Buffer
	Print(&b, f, fresh, "")
	first := strings.SplitN(b.String(), "\n", 2)[0]
	if !strings.HasPrefix(first, "Urgent: 2 urgent · 1 that do not move the icon · ") || strings.Contains(first, "warning") {
		t.Errorf("headline: %q", first)
	}
}

// Test data has its own count, whatever its level, and leaves the urgent
// and informational ones.
func TestHeadlineCountsTestDataApart(t *testing.T) {
	f := example(t)
	marked := 0
	for i := range f.Findings {
		fd := &f.Findings[i]
		if fd.State == "open" && fd.Level == "urgent" && marked == 0 {
			fd.LevelReasons = append(fd.LevelReasons, "test_data")
			fd.CountsForIcon = false
			marked++
		}
	}
	var b bytes.Buffer
	Print(&b, f, fresh, "")
	first := strings.SplitN(b.String(), "\n", 2)[0]
	if !strings.Contains(first, "1 urgent") || !strings.Contains(first, "1 in test data") || strings.Contains(first, "do not move") {
		t.Errorf("headline: %q", first)
	}
}

func TestNamed(t *testing.T) {
	if got := Named(contract.Location{Version: "4.0.0"}); got != "" {
		t.Errorf("nothing named: %q", got)
	}
	l := contract.Location{Version: "4.0.0", NamedVersions: []string{"4.0.1", "4.0.2"}, MoreNamed: 3}
	if got := Named(l); !strings.HasPrefix(got, "the advisory names 4.0.1, 4.0.2 and 3 more, not 4.0.0,") {
		t.Errorf("%q", got)
	}
}

// Several findings of one Volta Node: the steps go once, with the repos and
// the tools to move, and the other findings point to the first.
func TestPrintSaysOnceWhatUsesAVoltaNode(t *testing.T) {
	const site, steps = "s-volta", "install Node.js 22.24.0 with Volta and remove 22.23.4"
	var pins []contract.Pin
	for i := range 12 {
		pins = append(pins, contract.Pin{Kind: "volta-project", Path: fmt.Sprintf("/Users/ana/code/app-%02d", i)})
	}
	pins = append(pins, contract.Pin{Kind: "volta-tool", Name: "vercel", Version: "58.5.1", Path: "/v.json"})
	f := example(t)
	f.Sites = []contract.Site{{ID: site, Kind: "global", Path: "/Users/ana/.volta/tools/image/node/22.23.4"}}
	f.Findings = nil
	for _, id := range []string{"F-AAAAAAAAAA", "F-BBBBBBBBBB", "F-CCCCCCCCCC"} {
		f.Findings = append(f.Findings, contract.Finding{ID: id, Kind: "advisory", Level: "warning", State: "open", CountsForIcon: true, Package: "node",
			Locations: []contract.Location{{Site: site, Version: "22.23.4", CommandUnavailable: steps, PinnedBy: pins,
				UnavailableReasons: []contract.Reason{{Code: "volta_steps"}}}}})
	}
	print := func() string {
		var b bytes.Buffer
		Print(&b, f, fresh, "/Users/ana")
		return strings.Join(strings.Fields(b.String()), " ")
	}
	out := print()
	for want, n := range map[string]int{
		steps: 1, "no command: same as " + ShortID("F-AAAAAAAAAA"): 2,
		"change volta.node in the package.json of: ~/code/app-00, ": 1, "~/code/app-09, +2": 1, "app-10": 0,
		"Volta tools that run on it, to install again: vercel 58.5.1": 1, "nothing found": 0,
	} {
		if got := strings.Count(out, want); got != n {
			t.Errorf("%q %d times, want %d:\n%s", want, got, n, out)
		}
	}
	for i := range f.Findings {
		f.Findings[i].Locations[0].PinnedBy = nil
	}
	if out := print(); strings.Count(out, "nothing found that asks Volta for this version") != 1 {
		t.Errorf("does not say that nothing asks for it:\n%s", out)
	}
}

// What could be removed instead of updated is said once per site, with its
// command apart from the fix.
func TestPrintSaysWhatCouldGo(t *testing.T) {
	f := example(t)
	f.Sites = []contract.Site{{ID: "s", Kind: "global", Path: "/opt/homebrew/Cellar/virtualenv"}}
	f.Findings = nil
	for _, id := range []string{"F-AAAAAAAAAA", "F-BBBBBBBBBB"} {
		f.Findings = append(f.Findings, contract.Finding{ID: id, Kind: "advisory", Level: "warning", State: "open", CountsForIcon: true, Package: "virtualenv",
			Locations: []contract.Location{{Site: "s", Version: "20.35.4", Command: &contract.Command{Template: "brew-upgrade", Text: "brew upgrade 'virtualenv'"},
				Unneeded: &contract.Unneeded{Text: "nothing needs it", Command: &contract.Command{Template: "brew-uninstall", Text: "brew uninstall 'virtualenv'"}}}}})
	}
	var b bytes.Buffer
	Print(&b, f, fresh, "/Users/ana")
	for want, n := range map[string]int{"nothing needs it": 1, "remove it: ": 1, "brew uninstall 'virtualenv'": 1} {
		if got := strings.Count(b.String(), want); got != n {
			t.Errorf("%q %d times, want %d:\n%s", want, got, n, b.String())
		}
	}
}

// onePerPackage is the example's server finding (libssl3) as packages, with
// the same advisory.
func onePerPackage(t *testing.T, packages ...string) *contract.Findings {
	t.Helper()
	f := example(t)
	i := slices.IndexFunc(f.Findings, func(fd contract.Finding) bool { return fd.ID == "F-3HV8RT0QNM" })
	base := f.Findings[i]
	f.Findings = nil
	for n, name := range packages {
		fd := base
		fd.ID, fd.Package, fd.State = fmt.Sprintf("F-%dHV8RT0QNM", n), name, "open"
		fd.Locations = slices.Clone(base.Locations[:1])
		fd.Locations[0].Command = &contract.Command{Template: "apt-upgrade", Text: "sudo apt-get install --only-upgrade '" + name + "'"}
		f.Findings = append(f.Findings, fd)
	}
	return f
}

// The same cases as rowsThatDoNotSayTheSameAreApart of the app.
func TestRows(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*contract.Finding)
		want   int
	}{
		{"the same", func(*contract.Finding) {}, 1},
		{"version", func(f *contract.Finding) { f.Locations[0].Version = "9" }, 2},
		{"fixed", func(f *contract.Finding) { f.Locations[0].Fixed = "9" }, 2},
		{"command", func(f *contract.Finding) { f.Locations[0].Command = nil }, 2},
		{"level", func(f *contract.Finding) { f.Level = "info" }, 2},
		{"icon", func(f *contract.Finding) { f.CountsForIcon = !f.CountsForIcon }, 2},
		{"advisory", func(f *contract.Finding) { f.Advisories = []contract.AdvisoryRef{{ID: "OTHER-1"}} }, 2},
		{"muted", func(f *contract.Finding) { f.State = "muted" }, 2},
	} {
		f := onePerPackage(t, "a", "b")
		c.change(&f.Findings[1])
		if got := len(Rows(f.Findings)); got != c.want {
			t.Errorf("%s: %d rows, want %d", c.name, got, c.want)
		}
	}
	mac := onePerPackage(t, "a", "b")
	for i := range mac.Findings {
		mac.Findings[i].Locations[0].Machine = "local"
	}
	if got := len(Rows(mac.Findings)); got != 2 {
		t.Errorf("on this Mac: %d rows, want 2", got)
	}
}

func TestPrintJoinsThePackagesOfAnAdvisory(t *testing.T) {
	f := onePerPackage(t, "git", "git-man")
	for i := range f.Findings {
		f.Findings[i].Level, f.Findings[i].CountsForIcon = "urgent", true
	}
	f.Summary.Verdict = "urgent"
	var b bytes.Buffer
	Print(&b, f, fresh, "")
	out := b.String()
	if !strings.HasPrefix(out, "Urgent: 1 urgent · ") || !strings.Contains(out, "also in git-man (F-1HV8RT)") || strings.Count(out, "URGENT") != 1 {
		t.Errorf("%s", out)
	}
	// The informational ones are counted the same way.
	for i := range f.Findings {
		f.Findings[i].Level, f.Findings[i].CountsForIcon = "info", false
	}
	f.Summary.Verdict, f.Summary.Counts = "clear", contract.Counts{Info: 2}
	b.Reset()
	Print(&b, f, fresh, "")
	if out := b.String(); !strings.Contains(out, "· 1 informational") || !strings.Contains(out, "1 more open findings") {
		t.Errorf("%s", out)
	}
}

// A newer HeedGuard has a line of its own and is in no count.
func TestPrintSaysANewReleaseApart(t *testing.T) {
	f := &contract.Findings{Summary: contract.Summary{Verdict: "clear"}, Findings: []contract.Finding{{
		ID: "F-OWNVERSION", Kind: "outdated", Check: level.CheckOwnVersion, Package: "HeedGuard", State: "open", Level: level.Info,
		LevelReasons: []string{level.ReasonOutdated},
		Locations: []contract.Location{{Machine: "local", Version: "0.1.0", Latest: "0.2.0",
			Command: &contract.Command{Template: "brew-upgrade-cask", Text: "brew upgrade --cask 'heedguard/tap/heedguard'"}}},
	}}}
	var b strings.Builder
	Print(&b, f, time.Now(), "/Users/ana")
	out := b.String()
	if !strings.Contains(out, "HeedGuard 0.2.0 is available\n  upgrade: brew upgrade --cask 'heedguard/tap/heedguard'\n") {
		t.Errorf("no line for the new release:\n%s", out)
	}
	if strings.Contains(out, "informational") || strings.Contains(out, "more open findings") {
		t.Errorf("the new release is counted:\n%s", out)
	}

	old := version.Version
	version.Version = "0.2.0"
	b.Reset()
	Print(&b, f, time.Now(), "/Users/ana")
	version.Version = old
	if strings.Contains(b.String(), "is available") {
		t.Errorf("it offers the installed one:\n%s", b.String())
	}

	f.Findings[0].Locations[0].Command, f.Findings[0].Locations[0].CommandUnavailable = nil, "not installed with Homebrew"
	b.Reset()
	Print(&b, f, time.Now(), "/Users/ana")
	if !strings.Contains(b.String(), "is available\n  not installed with Homebrew\n") {
		t.Errorf("no reason:\n%s", b.String())
	}

	// Withdrawn, it is a finding like any other.
	f.Findings[0].LevelReasons, f.Findings[0].Level, f.Findings[0].CountsForIcon = []string{level.ReasonWithdrawnRelease}, level.Urgent, true
	f.Summary.Verdict = "urgent"
	b.Reset()
	Print(&b, f, time.Now(), "/Users/ana")
	if out := b.String(); strings.Contains(out, "is available") || !strings.Contains(out, "release withdrawn") || !strings.Contains(out, "1 urgent") {
		t.Errorf("withdrawn:\n%s", out)
	}
}

func TestAliasPutsHomebrewIDsLast(t *testing.T) {
	for want, ids := range map[string][]string{
		"CVE-2026-1":          {"BREW-a-CVE-2026-1", "CVE-2026-1", "GHSA-ab12-cd34-ef56"},
		"GHSA-ab12-cd34-ef56": {"BREW-a-GHSA-ab12-cd34-ef56", "GHSA-ab12-cd34-ef56"},
		"BREW-a-1":            {"BREW-a-1"},
		"":                    nil,
	} {
		if got := Alias(ids); got != want {
			t.Errorf("%v: %q, want %q", ids, got, want)
		}
	}
}
