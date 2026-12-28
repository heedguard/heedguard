package scan

import (
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/walk"
)

// The canary is a made-up advisory on a made-up
// package that every scan must find, end to end, before it writes
// anything: a lockfile read by the inventory, its dependency scope, the
// match, the fix template, the level and the summary. A false negative is
// the worst failure of the tool and a silent one; the corpus catches it in
// the tests, the canary on the user's machine. When it is not found the
// run fails with an error and changes no file. It never becomes a finding:
// it runs apart, on its own input, and nothing of it is kept.
const (
	CanaryPackage  = "@heedguard-canary/canary"
	CanaryVersion  = "0.0.0-canary.1"
	CanaryFixed    = "0.0.0-canary.2"
	CanaryAdvisory = "HEEDGUARD-CANARY-0001"
	canaryDir      = "canary"
)

//go:embed canary/package.json canary/package-lock.json
var canaryFiles embed.FS

// ErrCanary means the canary was not found as expected: some stage of the
// pipeline is broken, and the run must not report "all clear".
var ErrCanary = errors.New("scan canary not detected: the engine cannot be trusted to find vulnerabilities, so this run changed nothing")

// breakStage lets the tests break one stage of the canary's pipeline
// and see the run fail: "inventory" gets the *Input, "match" the
// *assessed, "output" the *contract.Findings.
var breakStage = func(stage string, v any) {}

// canaryRecord is the canary's advisory: critical, affecting the canary
// version and fixed in the next one.
func canaryRecord() *advisories.Record {
	r := &advisories.Record{
		ID:       CanaryAdvisory,
		Modified: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC),
		Severity: []advisories.Severity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
		Affected: []advisories.Affected{{
			Package: advisories.Package{Ecosystem: "npm", Name: CanaryPackage},
			Ranges: []advisories.Range{{Type: "SEMVER", Events: []advisories.Event{
				{Introduced: "0"}, {Fixed: CanaryFixed},
			}}},
		}},
	}
	r.DatabaseSpecific.Severity = "CRITICAL"
	return r
}

// canary runs the pipeline over the canary and checks what comes out.
func canary(cache string, shared *advisories.DB, now time.Time) error {
	dir := filepath.Join(cache, canaryDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"package.json", "package-lock.json"} {
		b, err := canaryFiles.ReadFile("canary/" + name)
		if err != nil {
			return err
		}
		if err := store.WriteAtomic(filepath.Join(dir, name), b); err != nil {
			return err
		}
	}
	lock := filepath.Join(dir, "package-lock.json")
	cand := walk.Candidate{Path: lock, Ecosystem: "npm", Kind: "lockfile", ModTime: now}

	in := Input{Version: inputVersion, Machine: Local, Name: "canary", StartedAt: now, ReadAt: now, Status: "ok",
		Packages: []Package{}, Repos: []walk.Repo{}, NotVerif: []contract.NotVerifiable{}}
	in.add(inventory.Collect(inventory.Env{}, []inventory.Collector{inventory.Lockfiles{Files: []walk.Candidate{cand}}}),
		map[string]walk.Candidate{lock: cand})

	breakStage("inventory", &in)
	db := shared.Sibling()
	db.AddSynthetic(canaryRecord())
	// A baseline an hour old makes the canary a new finding, so it also
	// checks the rule that moves the icon.
	baseline := now.Add(-time.Hour)
	a, err := assess(db, &in, nil, nil, now, false, "", 0, nil, &baseline)
	if err != nil {
		return err
	}
	breakStage("match", a)
	doc := findings.Build(findings.Document{EngineVersion: "canary", Packages: len(in.Packages), Sites: a.sites}, a.cur, now)
	breakStage("output", doc)
	return checkCanary(doc, lock)
}

// checkCanary says what is missing from the canary's findings.
func checkCanary(doc *contract.Findings, lock string) error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%w (%s)", ErrCanary, fmt.Sprintf(format, args...))
	}
	var f *contract.Finding
	for i := range doc.Findings {
		if slices.ContainsFunc(doc.Findings[i].Advisories, func(a contract.AdvisoryRef) bool { return a.ID == CanaryAdvisory }) {
			f = &doc.Findings[i]
		}
	}
	switch {
	case f == nil:
		return fail("no finding")
	case f.Kind != "advisory" || f.Package != CanaryPackage || f.Ecosystem != "npm":
		return fail("finding %s %s %s", f.Kind, f.Ecosystem, f.Package)
	case f.Level != "warning" || !f.CountsForIcon:
		return fail("level %s, counts for the icon %v", f.Level, f.CountsForIcon)
	case f.Fix == nil || !slices.Contains(f.Fix.Versions, CanaryFixed):
		return fail("fix %+v", f.Fix)
	case len(f.Locations) != 1:
		return fail("%d locations", len(f.Locations))
	}
	l := f.Locations[0]
	switch {
	case l.Path != lock || l.Version != CanaryVersion:
		return fail("location %s %s", l.Path, l.Version)
	case l.Relation != "direct" || l.Scope != "production":
		return fail("scope %s/%s", l.Relation, l.Scope)
	case l.Command == nil || l.Command.Template != "npm-install":
		return fail("command %+v, %s", l.Command, l.CommandUnavailable)
	case doc.Summary.Verdict != "warning" || doc.Summary.Counts.Warning != 1:
		return fail("summary %s, %d warnings", doc.Summary.Verdict, doc.Summary.Counts.Warning)
	}
	return nil
}
