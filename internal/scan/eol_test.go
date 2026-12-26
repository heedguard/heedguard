package scan

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
)

// writeLines puts a calendar where the update would.
func writeLines(t *testing.T, cache, eco string, lines []advisories.Line) {
	t.Helper()
	dir := filepath.Join(cache, "advisories", eco)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "lines.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	json.NewEncoder(z).Encode(lines)
	z.Close()
	f.Close()
}

// Homebrew formulas of a line and the version managers' installs are
// checked against their runtime's calendar; one without it is not.
func TestFindEOL(t *testing.T) {
	st := newStore(t)
	writeLines(t, st.Paths.Cache, advisories.EOLNode, []advisories.Line{
		{Line: "18", LTS: "2022-10-25", End: "2025-04-30"}, {Line: "24", LTS: "2025-10-28", End: "2028-04-30"}})
	writeLines(t, st.Paths.Cache, advisories.EOLPython, []advisories.Line{
		{Line: "3.9", Status: "end-of-life", End: "2025-10"}, {Line: "3.14", Status: "bugfix"}})
	in := &Input{Packages: []Package{
		{Ecosystem: "Homebrew", Name: "node@18", Version: "18.20.8", Path: "/opt/homebrew/Cellar/node@18/18.20.8", Source: "homebrew-formula"},
		{Ecosystem: "Homebrew", Name: "node", Version: "24.3.0", Path: "/opt/homebrew/Cellar/node/24.3.0", Source: "homebrew-formula"},
		{Ecosystem: "Homebrew", Name: "python@3.9", Version: "3.9.23_1", Path: "/opt/homebrew/Cellar/python@3.9/3.9.23_1", Source: "homebrew-formula"},
		{Ecosystem: "Homebrew", Name: "nodejs-helper@18", Version: "1.0", Path: "/x", Source: "homebrew-formula"},
		{Ecosystem: "Node", Name: "node", Version: "18.1.0", Path: "/u/.nvm/versions/node/v18.1.0", Source: "runtime", Manager: "nvm"},
		{Ecosystem: "Go", Name: "stdlib", Version: "1.22.0", Path: "/u/sdk/go1.22.0", Source: "runtime"}, // no calendar
	}}
	items, err := findEOL(advisories.Open(st.Paths.Cache), in, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		got = append(got, it.pkg.Path+" "+it.Line+" → "+it.MoveTo)
	}
	want := []string{
		"/opt/homebrew/Cellar/node@18/18.20.8 18 → 24",
		"/opt/homebrew/Cellar/python@3.9/3.9.23_1 3.9 → 3.14",
		"/u/.nvm/versions/node/v18.1.0 18 → 24",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %q, want %q", got[i], want[i])
		}
	}
}
