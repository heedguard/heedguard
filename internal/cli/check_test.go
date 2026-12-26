package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/budget"
	"github.com/heedguard/heedguard/internal/config"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/status"
	"github.com/heedguard/heedguard/internal/store"
)

func TestParseQuery(t *testing.T) {
	for arg, want := range map[string]string{
		"CVE-2021-23337":                  "advisory CVE-2021-23337",
		"ghsa-35jh-r3h4-6jhm":             "advisory ghsa-35jh-r3h4-6jhm",
		"MAL-2026-99901":                  "advisory MAL-2026-99901",
		"SOFA-macOS-26.1":                 "advisory SOFA-macOS-26.1",
		"npm/lodash":                      "package npm lodash",
		"npm/@scope/pkg":                  "package npm @scope/pkg",
		"pypi/Django":                     "package PyPI Django",
		"Go/golang.org/x/net":             "package Go golang.org/x/net",
		"CRATES.IO/serde":                 "package crates.io serde",
		"":                                "error",
		"lodash":                          "error",
		"CVE 2021":                        "error",
		"CVE-2021-1\x1b[31m":              "error",
		"CVE-2021-1\n":                    "error",
		"npm/":                            "error",
		"npm/-rf":                         "error",
		"debian/openssl":                  "error",
		"../../etc/passwd":                "error",
		"npm/a'b":                         "error",
		"npm/a‮b":                         "error",
		"npm/" + strings.Repeat("a", 300): "error",
		"\xff\xfe":                        "error",
	} {
		q, err := parseQuery(arg)
		got := "error"
		if err == nil {
			got = strings.TrimSpace(strings.Join([]string{q.Type, q.Advisory, q.Ecosystem, q.Package}, " "))
			got = strings.Join(strings.Fields(got), " ")
		}
		if got != want {
			t.Errorf("%q: %q, want %q", arg, got, want)
		}
	}
}

// check answers from the example findings.json: the code is status's over
// the findings it cites, by ID or alias in any case, or by package.
func TestCheckExample(t *testing.T) {
	run := func(args ...string) (int, contract.Check, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := Run(append([]string{"check", "--json"}, args...), &out, &errOut)
		var c contract.Check
		if code != status.Error {
			if err := json.Unmarshal(out.Bytes(), &c); err != nil {
				t.Fatalf("%s: %v\n%s", args, err, out.String())
			}
		}
		return code, c, errOut.String()
	}
	withFindings(t, exampleNow, func(*contract.Findings) {})
	cases := []struct {
		arg      string
		want     int
		findings []string
	}{
		{"MAL-2026-99901", status.Urgent, []string{"F-7KQ2M9X4BD"}},
		{"cve-2026-90003", status.Warnings, []string{"F-9ZC1WE5YPA"}},
		{"GHSA-ab12-cd34-ef56", status.Warnings, []string{"F-9ZC1WE5YPA"}},
		{"CVE-2026-90004", status.OK, []string{"F-6PB3XD8VWE"}},         // informational
		{"GHSA-9wv6-86v2-598j", status.Stale, []string{"F-2RJ7KA1FTW"}}, // resolved, but there is no inventory to check it against
		{"CVE-1999-0001", status.Stale, nil},                            // not in the local copy
		{"npm/undici", status.Warnings, []string{"F-9ZC1WE5YPA"}},
		{"PyPI/Python_Multipart", status.OK, []string{"F-6PB3XD8VWE"}}, // PyPI names are normalized
		{"npm/left-pad", status.OK, nil},
	}
	for _, c := range cases {
		code, doc, errOut := run(c.arg)
		var ids []string
		for _, f := range doc.Findings {
			ids = append(ids, f.ID)
		}
		if code != c.want || strings.Join(ids, ",") != strings.Join(c.findings, ",") {
			t.Errorf("%s: exit %d %v, want %d %v %s", c.arg, code, ids, c.want, c.findings, errOut)
		}
		if doc.Kind != contract.KindCheck || doc.SchemaVersion != 1 {
			t.Errorf("%s: header %+v", c.arg, doc.Header)
		}
	}
	// Stale data: a warning gives 4; an urgent still gives 2.
	withFindings(t, exampleNow.Add(49*time.Hour), func(*contract.Findings) {})
	if code, _, _ := run("npm/undici"); code != status.Stale {
		t.Errorf("stale warning: %d", code)
	}
	if code, _, _ := run("npm/colrs-term"); code != status.Urgent {
		t.Errorf("stale urgent: %d", code)
	}
	// No scan yet.
	withFindings(t, exampleNow, nil)
	if code, _, _ := run("npm/undici"); code != status.Stale {
		t.Errorf("no scan: %d", code)
	}
	// Hostile arguments are rejected without being echoed.
	var out, errOut bytes.Buffer
	if code := Run([]string{"check", "CVE-1\x1b]0;pwned\x07"}, &out, &errOut); code != status.Error || strings.Contains(errOut.String(), "pwned") {
		t.Errorf("hostile: %d %q", code, errOut.String())
	}
}

// Over a real update and scan: an alias finds its finding, a package where
// it is installed, an advisory of the copy that affects nothing gives 0,
// and the readable output says the same.
func TestCheckPipeline(t *testing.T) {
	spec := budget.Spec{Repos: 3, NPMPerRepo: 80, Installed: 120, Names: 200, NPMAdv: 300, GoAdv: 20}
	dir := t.TempDir()
	tree := filepath.Join(dir, "Developer")
	if err := budget.Tree(tree, spec); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(budget.NewSource(spec))
	defer srv.Close()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "d"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	oldStore, oldClock, oldUpd, oldEnv := openStore, clock, newUpdater, inventoryEnv
	t.Cleanup(func() { openStore, clock, newUpdater, inventoryEnv = oldStore, oldClock, oldUpd, oldEnv })
	openStore = func() (*store.Store, error) { return st, nil }
	clock = func() time.Time { return time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC) }
	newUpdater = func(cache string) *advisories.Updater {
		u := advisories.NewUpdater(cache)
		u.CVEListBase = "" // no list of every CVE
		budget.Point(u, srv.URL)
		u.Client = srv.Client()
		return u
	}
	os.Mkdir(filepath.Join(dir, "home"), 0o755)
	inventoryEnv = func() (inventory.Env, error) { return inventory.Env{Home: filepath.Join(dir, "home")}, nil }
	run := func(args ...string) (int, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := Run(args, &out, &errOut)
		return code, out.String() + errOut.String()
	}
	for _, a := range [][]string{{"config", "add-folder", tree}, {"update"}, {"scan"}} {
		if code, out := run(a...); code != ExitOK {
			t.Fatalf("%v: %d %s", a, code, out)
		}
	}
	doc, err := findings.Read(st)
	if err != nil || doc == nil {
		t.Fatal(err)
	}
	var target contract.Finding
	for _, f := range doc.Findings {
		if f.State == findings.Open && f.Ecosystem == "npm" {
			target = f
			break
		}
	}
	if target.ID == "" {
		t.Fatal("no open npm finding")
	}
	alias := strings.ToLower(target.Advisories[0].ID)
	code, out := run("check", alias)
	// The first scan sets the baseline: what it finds does not move the
	// icon, nor check's code.
	want := status.OK
	if target.CountsForIcon {
		want = map[string]int{"urgent": status.Urgent, "warning": status.Warnings}[target.Level]
	}
	if code != want || !strings.Contains(out, status.ShortID(target.ID)) {
		t.Errorf("check %s: %d, want %d\n%s", alias, code, want, out)
	}
	code, out = run("check", "--json", "npm/"+target.Package)
	var pc contract.Check
	json.Unmarshal([]byte(out), &pc)
	installed := false
	for _, p := range pc.Installed {
		installed = installed || p.Path == target.Locations[0].Path && p.Version == target.Locations[0].Version
	}
	if code != want || !installed || len(pc.Findings) == 0 {
		t.Errorf("check npm/%s: %d\n%s", target.Package, code, out)
	}

	// A Go record: the tree has no Go modules, so it affects nothing.
	cited := map[string]bool{}
	for _, f := range doc.Findings {
		for _, a := range f.Aliases {
			cited[a] = true
		}
	}
	id := ""
	for i := range spec.GoAdv {
		if c := fmt.Sprintf("BUDGET-Go-%06d", i); !cited[c] {
			id = c
			break
		}
	}
	code, out = run("check", "--json", id)
	var c contract.Check
	if err := json.Unmarshal([]byte(out), &c); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if code != status.OK || !c.Known || len(c.Records) != 1 || c.Records[0].Ecosystem != "Go" || len(c.Findings) != 0 {
		t.Errorf("check %s: %d %+v", id, code, c)
	}
	if c.Answer == nil || c.Answer.Result != contract.AnswerNotAffected || c.Answer.Reason != "not_installed" {
		t.Errorf("check %s: answer %+v", id, c.Answer)
	}
	if _, out := run("check", id); !strings.Contains(out, "It does not affect you: nothing it names is installed.") {
		t.Errorf("readable:\n%s", out)
	}
	// A server just added has not been read: this cannot say no any more.
	st.Lock()
	cfg, err := config.Load(st)
	if err == nil {
		cfg.Servers = append(cfg.Servers, contract.Server{Alias: "web", Mode: "agentless"})
		err = config.Save(st, cfg)
	}
	st.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if code, out := run("check", id); code != status.Stale || !strings.Contains(out, "the last scan did not read") {
		t.Errorf("with a server not read: %d\n%s", code, out)
	}
}
