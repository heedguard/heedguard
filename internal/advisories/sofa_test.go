package advisories

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The corpus copy of SOFA's feeds: macOS 27, 26 and 15, Safari 27 and 26.
func sofaFeed(t *testing.T, eco string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "corpus", "advisories", eco+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSOFARecords(t *testing.T) {
	recs, skipped, err := parseSOFA(MacOS, sofaFeed(t, MacOS), nil)
	if err != nil || skipped != 0 {
		t.Fatal(err, skipped)
	}
	// 11 releases: 27.0.1 has no CVEs and 27.0 opens its major version.
	if len(recs) != 9 {
		t.Errorf("%d records", len(recs))
	}
	for id, want := range map[string]string{
		"SOFA-macOS-26.7.2": ">=26.0 fixed 26.7.2",
		"SOFA-macOS-27.2.1": ">=27.0 fixed 27.2.1",
		"SOFA-macOS-15.8.1": ">=15.0 fixed 15.8.1",
		"SOFA-macOS-27.0":   "",
		"SOFA-macOS-27.0.1": "",
	} {
		r := recs[id]
		if (r == nil) != (want == "") || r != nil && eventsOf(r) != want {
			t.Errorf("%s: %v", id, r)
		}
	}
	if r := recs["SOFA-macOS-26.7.3"]; len(r.Aliases) != 8 || r.Aliases[0] != "CVE-2026-111497" || r.Published.IsZero() {
		t.Errorf("26.7.3: %+v", r)
	}

	// Safari is one sequence: its first release of a major fixes the
	// earlier ones too.
	recs, _, err = parseSOFA(Safari, sofaFeed(t, Safari), nil)
	if err != nil || len(recs) != 5 || eventsOf(recs["SOFA-Safari-27.0"]) != ">=0 fixed 27.0" {
		t.Fatal(err, len(recs))
	}
}

func TestSOFAHostile(t *testing.T) {
	feed := func(rel string) []byte {
		return []byte(`{"OSVersions":[{"OSVersion":"Tahoe 26","SecurityReleases":[` + rel + `,
			{"ProductVersion":"26.7.3","ReleaseDate":"2026-11-09T00:00:00Z","CVEs":{"CVE-2026-111497":{}}}]}]}`)
	}
	for name, rel := range map[string]string{
		"shell in the version": `{"ProductVersion":"26.7.2; id","ReleaseDate":"2026-10-26T00:00:00Z","CVEs":{"CVE-2026-1000":{}}}`,
		"version with a v":     `{"ProductVersion":"v26.7.2","ReleaseDate":"2026-10-26T00:00:00Z","CVEs":{"CVE-2026-1000":{}}}`,
		"four parts":           `{"ProductVersion":"26.7.2.1","ReleaseDate":"2026-10-26T00:00:00Z","CVEs":{"CVE-2026-1000":{}}}`,
		"bad CVE":              `{"ProductVersion":"26.7.2","ReleaseDate":"2026-10-26T00:00:00Z","CVEs":{"CVE-2026-1; id":{}}}`,
		"no date":              `{"ProductVersion":"26.7.2","CVEs":{"CVE-2026-1000":{}}}`,
	} {
		recs, skipped, err := parseSOFA(MacOS, feed(rel), nil)
		if err != nil || skipped != 1 || len(recs) != 1 || recs["SOFA-macOS-26.7.3"] == nil {
			t.Errorf("%s: %v %d %d", name, err, skipped, len(recs))
		}
	}
	for name, body := range map[string]string{
		"not JSON":      `<html>`,
		"no versions":   `{"OSVersions":[]}`,
		"Safari's feed": `{"AppVersions":[{"AppVersion":"Safari 27","SecurityReleases":[]}]}`,
	} {
		if _, _, err := parseSOFA(MacOS, []byte(body), nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A feed whose newest release of a major version goes back is rejected,
// even when it has as many releases as the copy.
func TestSOFARollback(t *testing.T) {
	old, _, err := parseSOFA(MacOS, sofaFeed(t, MacOS), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join("testdata", "sofa-macos-rollback.json"))
	if err != nil {
		t.Fatal(err)
	}
	recs, _, err := parseSOFA(MacOS, b, nil)
	if err != nil || len(recs) != len(old) {
		t.Fatalf("the altered feed reads as %d records, %v", len(recs), err)
	}
	_, _, err = parseSOFA(MacOS, b, old)
	if !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "26.7.3 went back to 26.7.2") {
		t.Fatalf("%v", err)
	}
	// A whole major version that disappears, too.
	delete(old, "SOFA-macOS-26.7.2")
	recs, _, _ = parseSOFA(MacOS, sofaFeed(t, MacOS), nil)
	for id := range recs {
		if strings.HasPrefix(id, "SOFA-macOS-15.") {
			delete(recs, id)
		}
	}
	if err := checkNewest(MacOS, old, recs); err == nil || !strings.Contains(err.Error(), "15.8.3 went back to none") {
		t.Fatalf("%v", err)
	}
}

type fakeFile struct {
	mu   sync.Mutex
	body []byte
	gets int
}

func (f *fakeFile) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	etag := fmt.Sprintf(`W/"%x"`, sha256.Sum256(f.body))
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	f.gets++
	w.Header().Set("ETag", etag)
	w.Write(f.body)
}

func TestSOFASource(t *testing.T) {
	e := newEnv(t)
	mac, saf := &fakeFile{body: sofaFeed(t, MacOS)}, &fakeFile{body: sofaFeed(t, Safari)}
	ms, ss := httptest.NewServer(mac), httptest.NewServer(saf)
	t.Cleanup(ms.Close)
	t.Cleanup(ss.Close)
	e.u.MacOSURL, e.u.SafariURL = ms.URL, ss.URL
	run := func() map[string]Result {
		t.Helper()
		rs, _ := e.u.Run(context.Background(), e.st, []string{MacOS, Safari}, RunID(e.now))
		out := map[string]Result{}
		for _, r := range rs {
			out[r.Name] = r
		}
		return out
	}
	rs := run()
	if r := rs["sofa-macOS"]; r.Mode != "full" || r.Records != 9 || r.Err != nil {
		t.Fatalf("%+v", r)
	}
	if r := rs["sofa-Safari"]; r.Mode != "full" || r.Records != 5 {
		t.Fatalf("%+v", r)
	}
	recs, err := Open(e.st.Paths.Cache).Lookup(MacOS, "macOS")
	if err != nil || len(recs) != 9 {
		t.Fatal(len(recs), err)
	}
	if rs = run(); rs["sofa-macOS"].Mode != "unchanged" || rs["sofa-Safari"].Mode != "unchanged" || mac.gets != 1 {
		t.Fatalf("304: %+v", rs)
	}

	// The altered feed is rejected and the copy kept.
	b, err := os.ReadFile(filepath.Join("testdata", "sofa-macos-rollback.json"))
	if err != nil {
		t.Fatal(err)
	}
	mac.mu.Lock()
	mac.body = b
	mac.mu.Unlock()
	if r := run()["sofa-macOS"]; r.Mode != "rejected" {
		t.Fatalf("rollback: %+v", r)
	}
	if g, _ := Open(e.st.Paths.Cache).Get(MacOS, "SOFA-macOS-26.7.3"); g == nil {
		t.Error("copy not kept")
	}
}
