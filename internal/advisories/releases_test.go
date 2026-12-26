package advisories

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

func releasesJSON(updated, latest, withdrawn string) string {
	return fmt.Sprintf(`{"kind":"heedguard-releases","schema_version":1,"updated":%q,"latest":%q,"withdrawn":[%s]}`, updated, latest, withdrawn)
}

func TestParseReleases(t *testing.T) {
	const day = "2026-12-20T10:00:00Z"
	old := &ReleaseList{Latest: "0.3.0"}
	for name, c := range map[string]struct {
		body string
		old  *ReleaseList
		ok   bool
	}{
		"plain":                      {releasesJSON(day, "0.2.0", `"0.1.0-beta.1"`), nil, true},
		"a field not known yet":      {`{"kind":"heedguard-releases","schema_version":1,"updated":"2026-12-20T10:00:00Z","latest":"1.0.0","withdrawn":[],"more":1}`, nil, true},
		"every release withdrawn":    {releasesJSON(day, "", `"0.1.0"`), nil, true},
		"newer than the copy":        {releasesJSON(day, "0.4.0", ``), old, true},
		"back, the last withdrawn":   {releasesJSON(day, "0.2.0", `"0.3.0"`), old, true},
		"back without a reason":      {releasesJSON(day, "0.2.0", ``), old, false},
		"gone without a reason":      {releasesJSON(day, "", `"0.1.0"`), old, false},
		"not JSON":                   {`<html>`, nil, false},
		"cut":                        {releasesJSON(day, "0.2.0", ``)[:60], nil, false},
		"something after":            {releasesJSON(day, "0.2.0", ``) + "x", nil, false},
		"another file":               {`{"kind":"config","schema_version":1}`, nil, false},
		"another version":            {strings.Replace(releasesJSON(day, "0.2.0", ``), `n":1`, `n":2`, 1), nil, false},
		"no withdrawn list":          {`{"kind":"heedguard-releases","schema_version":1,"updated":"2026-12-20T10:00:00Z","latest":"1.0.0"}`, nil, false},
		"no date":                    {`{"kind":"heedguard-releases","schema_version":1,"latest":"1.0.0","withdrawn":[]}`, nil, false},
		"empty":                      {releasesJSON(day, "", ``), nil, false},
		"a command for a version":    {releasesJSON(day, "0.2.0; rm -rf ~", ``), nil, false},
		"a withdrawn non-version":    {releasesJSON(day, "0.2.0", `"0.1.0","*"`), nil, false},
		"the latest one withdrawn":   {releasesJSON(day, "0.2.0", `"0.2.0"`), nil, false},
		"a number with leading zero": {releasesJSON(day, "0.02.0", ``), nil, false},
	} {
		r, err := parseReleases([]byte(c.body), c.old)
		if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrRejected) {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.2.0", "0.1.9", true}, {"0.10.0", "0.9.0", true}, {"0.2.0", "0.2.0", false}, {"0.1.0", "0.2.0", false},
		{"0.2.0", "0.2.0-beta.2", true}, {"0.2.0-beta.10", "0.2.0-beta.9", true}, {"0.2.0-beta.1", "0.2.0", false},
		{"", "0.1.0", false}, {"0.2.0", "dev", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

// The list is downloaded without saying which version asks. A bad one keeps
// the copy, and never makes the advisories out of date.
func TestSyncReleases(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	body, status := releasesJSON("2026-12-20T10:00:00Z", "0.2.0", ``), http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev.json" {
			w.Header().Set("Last-Modified", now.Format(http.TimeFormat))
			fmt.Fprint(w, `{"dateReleased":"2026-12-24T00:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"2026-12-01"}]}`)
			return
		}
		if ua := r.Header.Get("User-Agent"); ua != "heedguard" || r.URL.RawQuery != "" {
			t.Errorf("it says %q %q", ua, r.URL.RawQuery)
		}
		tag := fmt.Sprintf(`"%x"`, body)
		w.Header().Set("ETag", tag)
		if status == http.StatusOK && r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: dir + "/data", Config: dir + "/data", Cache: dir + "/cache"})
	if err != nil {
		t.Fatal(err)
	}
	u := NewUpdater(st.Paths.Cache)
	u.ReleasesURL, u.KEVURL, u.Client = srv.URL+"/releases.json", srv.URL+"/kev.json", srv.Client()
	u.Now = func() time.Time { return now }
	if _, err := Open(st.Paths.Cache).Releases(); !errors.Is(err, ErrNotDownloaded) {
		t.Errorf("before the first download: %v", err)
	}
	step := func(name, mode, latest string) {
		t.Helper()
		now = now.Add(time.Hour)
		rs, err := u.Run(context.Background(), st, []string{Releases}, RunID(now))
		if err != nil || rs[0].Mode != mode {
			t.Errorf("%s: %s, want %s: %v, %v", name, rs[0].Mode, mode, rs[0].Err, err)
		}
		if r, err := Open(st.Paths.Cache).Releases(); err != nil || r.Latest != latest {
			t.Errorf("%s: the copy has %+v %v", name, r, err)
		}
		var s contract.State
		if err := st.ReadJSON(store.StateFile, contract.KindState, &s); err != nil || s.LastUpdateAt == nil || !s.LastUpdateAt.Equal(now) {
			t.Errorf("%s: the advisories are not up to date: %v %v", name, s.LastUpdateAt, err)
		}
	}
	step("first", "full", "0.2.0")
	step("again", "unchanged", "0.2.0")
	good := body
	body = releasesJSON("2026-12-19T10:00:00Z", "0.3.0", ``)
	step("an older file", "rejected", "0.2.0")
	body = releasesJSON("2027-12-19T10:00:00Z", "0.3.0", ``)
	step("from the future", "rejected", "0.2.0")
	body = "<html>"
	step("corrupt", "rejected", "0.2.0")
	body = good + strings.Repeat(" ", maxReleases)
	step("too large", "rejected", "0.2.0")
	status = http.StatusNotFound
	step("missing", "error", "0.2.0")
	u.ReleasesURL = "http://127.0.0.1:1/releases.json"
	step("offline", "error", "0.2.0")
	u.ReleasesURL, status = srv.URL+"/releases.json", http.StatusOK
	body = releasesJSON("2026-12-21T10:00:00Z", "0.3.0", `"0.2.0"`)
	step("a new one", "full", "0.3.0")
}
