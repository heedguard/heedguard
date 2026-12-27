package status

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/fix"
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
