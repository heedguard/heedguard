package activity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

var hdr = contract.Header{Kind: contract.KindActivity, SchemaVersion: contract.Versions[contract.KindActivity]}

func newStore(t *testing.T) *store.Store {
	t.Helper()
	d := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(d, "data"), Config: filepath.Join(d, "data"), Cache: filepath.Join(d, "cache")})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestReadAndSummary(t *testing.T) {
	st := newStore(t)
	st.Lock()
	t0 := time.Date(2026, 12, 11, 9, 0, 0, 0, time.Local)
	day := t0.Format("2006-01-02")
	lines := []contract.Activity{
		{Header: hdr, At: t0.AddDate(0, 0, -10), Run: "R-old", Type: "error", Source: "kev", Message: "timeout"},
		{Header: hdr, At: t0, Run: "R-1", Type: "update", Sources: []contract.UpdateSource{{Name: "osv-npm", Mode: "incremental", RecordsChanged: 300}, {Name: "kev", Mode: "rejected", RecordsChanged: 0}}},
		{Header: hdr, At: t0, Run: "R-1", Type: "match", NewAdvisories: 312, NotInstalled: map[string]int{"npm": 300, "PyPI": 9}, VersionNotAffected: make([]contract.NotAffected, 3)},
		{Header: hdr, At: t0, Run: "R-1", Type: "resolution", Finding: "F-1", Resolution: "upgraded"},
		{Header: hdr, At: t0.Add(time.Hour), Run: "R-2", Type: "decision", Decision: &contract.Decision{ID: "D-1"}, Change: "created"},
		{Header: hdr, At: t0.Add(time.Hour), Run: "R-2", Type: "decision", Decision: &contract.Decision{ID: "D-2"}, Change: "expired"},
	}
	for _, l := range lines {
		if err := st.AppendActivity(l.At.Format("2006-01-02"), l); err != nil {
			t.Fatal(err)
		}
	}
	// A line of a newer version and a line cut by a crash.
	if err := st.AppendActivity(day, map[string]any{"kind": "activity", "schema_version": 99, "run": "R-3", "type": "scan"}); err != nil {
		t.Fatal(err)
	}
	st.Unlock()
	f, _ := os.OpenFile(filepath.Join(st.Paths.Data, store.ActivityDir, day+".jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"kind":"activity","schema_version":1,"run":"R-4","ty`)
	f.Close()

	runs, bad, err := Read(st, t0.AddDate(0, 0, -1))
	if err != nil {
		t.Fatal(err)
	}
	if bad != 1 || len(runs) != 2 || runs[0].ID != "R-1" || len(runs[0].Lines) != 3 {
		t.Fatalf("bad %d, runs %+v", bad, runs)
	}
	want := "advisories updated: 300 records changed (kev rejected) · 312 new advisories · 309 not installed · 3 versions not affected · 0 affect you · 1 resolved"
	if got := Summary(runs[0]); got != want {
		t.Errorf("summary\n got %s\nwant %s", got, want)
	}
	if got := Summary(runs[1]); got != "decisions: 1 created, 1 expired" {
		t.Errorf("summary %s", got)
	}
	if runs, _, _ := Read(st, t0.AddDate(0, 0, -30)); len(runs) != 3 || !strings.Contains(Summary(runs[0]), "1 error") {
		t.Errorf("older runs: %+v", runs)
	}
}

func TestReadWithoutLog(t *testing.T) {
	st := newStore(t)
	os.RemoveAll(filepath.Join(st.Paths.Data, store.ActivityDir))
	if runs, bad, err := Read(st, time.Now()); err != nil || len(runs) != 0 || bad != 0 {
		t.Fatalf("%v %d %v", runs, bad, err)
	}
}
