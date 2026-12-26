package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/status"
	"github.com/heedguard/heedguard/internal/store"
)

// withFindings puts the example findings.json in a scratch store and sets
// the clock.
func withFindings(t *testing.T, now time.Time, edit func(*contract.Findings)) []byte {
	t.Helper()
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "d"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	oldStore, oldClock := openStore, clock
	t.Cleanup(func() { openStore, clock = oldStore, oldClock })
	openStore = func() (*store.Store, error) { return st, nil }
	clock = func() time.Time { return now }
	if edit == nil {
		return nil
	}
	b, err := os.ReadFile("../../testdata/contract/findings-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f contract.Findings
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	edit(&f)
	st.Lock()
	err = st.WriteJSON(store.FindingsFile, f)
	st.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "d", store.FindingsFile))
	return b
}

var exampleNow = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func runStatus(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := Run(append([]string{"status"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestStatusExitCodes(t *testing.T) {
	cases := []struct {
		name    string
		now     time.Time
		verdict string
		args    []string
		want    int
	}{
		{"urgent", exampleNow, "urgent", nil, status.Urgent},
		{"warning", exampleNow, "warning", nil, status.Warnings},
		{"clear", exampleNow, "clear", nil, status.OK},
		{"clear strict", exampleNow, "clear", []string{"--strict"}, status.NotVerifiable},
		{"stale", exampleNow.Add(49 * time.Hour), "warning", []string{"--json"}, status.Stale},
		{"urgent json", exampleNow, "urgent", []string{"--json", "--strict"}, status.Urgent},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withFindings(t, c.now, func(f *contract.Findings) { f.Summary.Verdict = c.verdict })
			if code, out, errOut := runStatus(c.args...); code != c.want {
				t.Errorf("exit %d, want %d\n%s%s", code, c.want, out, errOut)
			}
		})
	}
	t.Run("no scan", func(t *testing.T) {
		withFindings(t, exampleNow, nil)
		if code, _, _ := runStatus(); code != status.Stale {
			t.Errorf("exit %d, want %d", code, status.Stale)
		}
		if code, out, _ := runStatus("--json"); code != status.Stale || out != "" {
			t.Errorf("--json: exit %d, output %q", code, out)
		}
	})
	t.Run("bad argument", func(t *testing.T) {
		withFindings(t, exampleNow, nil)
		if code, _, _ := runStatus("now"); code != status.Error {
			t.Errorf("exit %d, want %d", code, status.Error)
		}
	})
	t.Run("unreadable findings", func(t *testing.T) {
		withFindings(t, exampleNow, nil)
		st, _ := openStore()
		os.WriteFile(filepath.Join(st.Paths.Data, store.FindingsFile), []byte(`{"kind":"findings","schema_version":99}`), 0o600)
		if code, _, _ := runStatus(); code != status.Error {
			t.Errorf("exit %d, want %d", code, status.Error)
		}
	})
}

// status --json is findings.json, field for field, plus stale when the data
// is out of date.
func TestStatusJSONIsTheContract(t *testing.T) {
	for _, stale := range []bool{false, true} {
		now := exampleNow
		if stale {
			now = now.Add(72 * time.Hour)
		}
		file := withFindings(t, now, func(*contract.Findings) {})
		_, out, errOut := runStatus("--json")
		if errOut != "" {
			t.Fatal(errOut)
		}
		var got, want map[string]any
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		json.Unmarshal(file, &want)
		if stale {
			want["stale"] = true
		}
		g, _ := json.Marshal(got)
		w, _ := json.Marshal(want)
		if !bytes.Equal(g, w) {
			t.Errorf("stale=%v: status --json differs from findings.json\n got %s\nwant %s", stale, g, w)
		}
		dec := json.NewDecoder(bytes.NewReader([]byte(out)))
		dec.DisallowUnknownFields()
		var f contract.Findings
		if err := dec.Decode(&f); err != nil {
			t.Errorf("not the contract: %v", err)
		}
	}
}
