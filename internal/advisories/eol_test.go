package advisories

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEOLParsers(t *testing.T) {
	node, skipped, err := parseNodeSchedule([]byte(`{"v18":{"start":"2022-04-19","lts":"2022-10-25","end":"2025-04-30"},
	  "v0.12":{"start":"2015-02-06","end":"2016-12-31"},"v99":{"start":"soon","end":"never"},"v22":{"start":"2024-04-24","end":"2027-04-30"}}`))
	if err != nil || len(node) != 2 || skipped != 2 {
		t.Errorf("node: %+v %d %v", node, skipped, err)
	}
	py, skipped, err := parsePythonCycle([]byte(`{"3.9":{"status":"end-of-life","end_of_life":"2025-10"},
	  "3.14":{"status":"bugfix","first_release":"2025-10-07","end_of_life":"2030-10"},"3.x":{"status":"bugfix"},"3.8":{"status":"dead"}}`))
	if err != nil || len(py) != 2 || skipped != 2 {
		t.Errorf("python: %+v %d %v", py, skipped, err)
	}
	gol, skipped, err := parseGoReleases([]byte(`[{"version":"go1.27.5","stable":true},{"version":"go1.28rc1","stable":false},
	  {"version":"go1.26.12","stable":true},{"version":"go1.26.11","stable":true},{"version":"rm -rf","stable":true}]`))
	if err != nil || len(gol) != 2 || skipped != 2 { // the rc and the hostile one
		t.Errorf("go: %+v %d %v", gol, skipped, err)
	}
	if _, _, err := parseNodeSchedule([]byte(`[`)); err == nil {
		t.Error("broken JSON accepted")
	}
}

func TestEOLCheck(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	node := Calendar{Runtime: "node", Lines: []Line{
		{Line: "18", LTS: "2022-10-25", End: "2025-04-30"}, {Line: "22", LTS: "2024-10-29", End: "2027-04-30"},
		{Line: "24", LTS: "2025-10-28", End: "2028-04-30"}, {Line: "25", End: "2026-06-01"},
		{Line: "26", LTS: "2027-10-20", End: "2029-04-30"}}}
	py := Calendar{Runtime: "python", Lines: []Line{
		{Line: "3.9", Status: "end-of-life", End: "2025-10"}, {Line: "3.12", Status: "security"},
		{Line: "3.14", Status: "bugfix"}, {Line: "3.15", Status: "prerelease"}}}
	gol := Calendar{Runtime: "go", Lines: []Line{{Line: "1.26"}, {Line: "1.27"}}}
	for _, c := range []struct {
		cal     Calendar
		version string
		want    string
	}{
		{node, "18.20.4", "18 unsupported 2025-04-30 → 24"},
		{node, "25.0.0", "25 unsupported 2026-06-01 → 24"},
		{node, "22.10.0", "22 supported"},
		{node, "16.0.0", "16 supported"}, // not in the calendar: not counted
		{py, "3.9.18", "3.9 unsupported 2025-10 → 3.14"},
		{py, "3.12.4", "3.12 supported"},
		{py, "3.15.0a1", "3.15 supported"},
		{gol, "1.22.0", "1.22 unsupported  → 1.27"},
		{gol, "1.9.7", "1.9 unsupported  → 1.27"},
		{gol, "1.26.3", "1.26 supported"},
		{gol, "1.28rc1", "1.28 supported"},
		{gol, "garbage", " supported"},
	} {
		s := c.cal.Check(c.version, now)
		got := s.Line + " supported"
		if s.Unsupported {
			got = s.Line + " unsupported " + s.Since + " → " + s.MoveTo
		}
		if got != c.want {
			t.Errorf("%s %s: %q, want %q", c.cal.Runtime, c.version, got, c.want)
		}
	}
}

// A calendar is downloaded whole, kept with its ETag, and a list that lost
// more than half its lines keeps the previous copy.
func TestSyncEOL(t *testing.T) {
	body := `[{"version":"go1.27.5","stable":true},{"version":"go1.26.12","stable":true}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"`+body[:20]+`"`)
		if r.Header.Get("If-None-Match") == `"`+body[:20]+`"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Write([]byte(body))
	}))
	defer srv.Close()
	dir := t.TempDir()
	u := NewUpdater(dir)
	u.EOLGoURL, u.Client = srv.URL, srv.Client()
	u.dir = dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	r := u.syncEOL(context.Background(), EOLGo, watermark{})
	if r.Err != nil || r.Mode != "full" || r.Records != 2 || r.Name != "eol-go" {
		t.Fatalf("first: %+v", r)
	}
	if r := u.syncEOL(context.Background(), EOLGo, watermark{Records: 2}); r.Mode != "unchanged" {
		t.Errorf("second: %+v", r)
	}
	c, err := (&DB{dir: dir}).EOL("go")
	if err != nil || len(c.Lines) != 2 || c.Lines[0].Line != "1.26" {
		t.Errorf("EOL: %+v %v", c, err)
	}
	body = `[{"version":"go1.27.6","stable":true}]`
	os.Remove(filepath.Join(dir, EOLGo, "meta.json"))
	if r := u.syncEOL(context.Background(), EOLGo, watermark{Records: 4}); r.Mode != "rejected" || !strings.Contains(r.Err.Error(), "lines") {
		t.Errorf("shrunk: %+v", r)
	}
	if _, err := (&DB{dir: t.TempDir()}).EOL("node"); err != ErrNotDownloaded {
		t.Errorf("missing: %v", err)
	}
}
