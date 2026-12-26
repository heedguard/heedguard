package contract

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

const fixtures = "../../testdata/contract"

func read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// strict decodes refusing unknown fields: a key in a fixture that the types
// do not have is a typo on one side of the contract.
func strict(t *testing.T, data []byte, v any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatal(err)
	}
}

func TestFixturesMatchTypes(t *testing.T) {
	cases := []struct {
		file, kind string
		into       any
		max        int
	}{
		{"findings-v1.json", KindFindings, &Findings{}, MaxLargeFile},
		{"decisions-v1.json", KindDecisions, &Decisions{}, MaxSmallFile},
		{"config-v2.json", KindConfig, &Config{}, MaxSmallFile},
		{"state-v1.json", KindState, &State{}, MaxSmallFile},
		{"inventory-v1.json", KindInventory, &Inventory{}, MaxLargeFile},
		{"progress-v1.json", KindProgress, &Progress{}, MaxSmallFile},
		{"ssh_hosts-v1.json", KindSSHHosts, &SSHHosts{}, MaxSmallFile},
		{"check-v1.json", KindCheck, &Check{}, MaxLargeFile},
		{"check_not_affected-v1.json", KindCheck, &Check{}, MaxLargeFile},
		{"check_cve-v1.json", KindCheck, &Check{}, MaxLargeFile},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			data := read(t, c.file)
			if len(data) > c.max {
				t.Fatalf("%d bytes, over the limit", len(data))
			}
			if _, err := CheckHeader(data, c.kind); err != nil {
				t.Fatal(err)
			}
			strict(t, data, c.into)
		})
	}
}

func TestActivityLines(t *testing.T) {
	sc := bufio.NewScanner(bytes.NewReader(read(t, "activity-v1.jsonl")))
	types := map[string]bool{}
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) > MaxLogLine {
			t.Fatalf("line over %d bytes", MaxLogLine)
		}
		if _, err := CheckHeader(line, KindActivity); err != nil {
			t.Fatal(err)
		}
		var a Activity
		strict(t, line, &a)
		types[a.Type] = true
	}
	for _, want := range []string{"scan", "update", "match", "decision", "config", "error", "cve_list"} {
		if !types[want] {
			t.Errorf("no %q line in the example log", want)
		}
	}
}

func TestCheckHeaderRefuses(t *testing.T) {
	cases := []struct {
		name, data, kind string
		unsupported      bool
	}{
		{"newer version", `{"kind":"findings","schema_version":99}`, KindFindings, true},
		{"version zero", `{"kind":"findings","schema_version":0}`, KindFindings, true},
		{"missing version", `{"kind":"findings"}`, KindFindings, true},
		{"other kind", `{"kind":"decisions","schema_version":1}`, KindFindings, false},
		{"no header", `{}`, KindConfig, false},
		{"not json", `schema_version: 1`, KindConfig, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := CheckHeader([]byte(c.data), c.kind)
			if err == nil {
				t.Fatal("accepted")
			}
			if got := errors.Is(err, ErrUnsupported); got != c.unsupported {
				t.Fatalf("ErrUnsupported = %v, want %v (%v)", got, c.unsupported, err)
			}
		})
	}
}

var (
	findingID  = regexp.MustCompile(`^F-[0-9A-HJKMNP-TV-Z]{10}$`) // Crockford base32
	decisionID = regexp.MustCompile(`^D-[0-9A-HJKMNP-TV-Z]{10}$`)
	date       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// TestFindingsExampleIsConsistent keeps the example honest: references
// resolve, enums hold known values and the summary matches the findings.
func TestFindingsExampleIsConsistent(t *testing.T) {
	var f Findings
	strict(t, read(t, "findings-v1.json"), &f)
	var d Decisions
	strict(t, read(t, "decisions-v1.json"), &d)

	in := func(v string, set ...string) bool {
		for _, s := range set {
			if v == s {
				return true
			}
		}
		return false
	}
	sites := map[string]bool{}
	for _, s := range f.Sites {
		sites[s.ID] = true
		if !in(s.Kind, "repo", "global", "formula", "cask", "app", "system", "server") {
			t.Errorf("site %s: kind %q", s.ID, s.Kind)
		}
		if s.MutedUntil != "" && !date.MatchString(s.MutedUntil) {
			t.Errorf("site %s: muted_until %q", s.ID, s.MutedUntil)
		}
	}
	decisions := map[string]Decision{}
	for _, x := range d.Decisions {
		if !decisionID.MatchString(x.ID) {
			t.Errorf("decision ID %q", x.ID)
		}
		if (x.Target.Finding == "") == (x.Target.Repo == nil) {
			t.Errorf("decision %s: target must be a finding or a repo", x.ID)
		}
		if x.Action == "mute" && !date.MatchString(x.Until) {
			t.Errorf("decision %s: mute without until", x.ID)
		}
		if x.Action == "accept_risk" && x.Until != "" {
			t.Errorf("decision %s: accept_risk with until", x.ID)
		}
		decisions[x.ID] = x
	}

	var c Counts
	for _, x := range f.Findings {
		if !findingID.MatchString(x.ID) {
			t.Errorf("finding ID %q", x.ID)
		}
		if !in(x.Level, "urgent", "warning", "info") || !in(x.State, "open", "muted", "accepted", "resolved", "withdrawn") ||
			!in(x.Kind, "advisory", "malicious", "posture", "outdated") {
			t.Errorf("finding %s: level %q, state %q, kind %q", x.ID, x.Level, x.State, x.Kind)
		}
		if (x.Kind == "posture") != (x.Check != "") {
			t.Errorf("finding %s: check is set only for posture", x.ID)
		}
		if x.Decision != nil {
			if dec, ok := decisions[x.Decision.ID]; !ok || dec.Target.Finding != x.ID {
				t.Errorf("finding %s: decision %s not in decisions.json for it", x.ID, x.Decision.ID)
			}
		}
		if (x.State == "resolved") != (x.ResolvedAt != nil && x.Resolution != nil) {
			t.Errorf("finding %s: resolved_at and resolution go with state resolved", x.ID)
		}
		for _, l := range x.Locations {
			if !sites[l.Site] {
				t.Errorf("finding %s: unknown site %q", x.ID, l.Site)
			}
			if !in(l.FixKind, "direct", "regenerate", "range", "none", "unknown") {
				t.Errorf("finding %s: fix_kind %q", x.ID, l.FixKind)
			}
			if l.Command != nil && l.CommandUnavailable != "" {
				t.Errorf("finding %s: command and command_unavailable together", x.ID)
			}
		}
		switch x.State {
		case "open":
			switch x.Level {
			case "urgent":
				c.Urgent++
			case "warning":
				c.Warning++
			case "info":
				c.Info++
			}
		case "muted":
			c.Muted++
		case "accepted":
			c.Accepted++
		case "resolved":
			c.Resolved++
		}
	}
	c.NotVerifiable = len(f.NotVerifiable)
	if c != f.Summary.Counts {
		t.Errorf("summary counts %+v, findings give %+v", f.Summary.Counts, c)
	}
	if want := map[bool]string{true: "urgent", false: "warning"}[c.Urgent > 0]; f.Summary.Verdict != want {
		t.Errorf("verdict %q, want %q", f.Summary.Verdict, want)
	}
}

// history.jsonl.gz, without its compression: a header and a line per package.
func TestHistoryLines(t *testing.T) {
	head, rest, _ := bytes.Cut(read(t, "history-v1.jsonl"), []byte("\n"))
	if _, err := CheckHeader(head, KindHistory); err != nil {
		t.Fatal(err)
	}
	n := 0
	for line := range bytes.Lines(rest) {
		var e HistoryEntry
		strict(t, line, &e)
		if e.Ecosystem == "" || e.Package == "" || e.Version == "" || e.Path == "" || e.SeenFrom == "" || e.SeenUntil < e.SeenFrom {
			t.Errorf("entry: %+v", e)
		}
		n++
	}
	if n == 0 {
		t.Error("no entries")
	}
}
