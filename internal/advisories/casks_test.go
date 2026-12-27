package advisories

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/store"
)

// cask.json is untrusted: a cask whose fields do not fit is skipped, and a
// list that shrinks to under half of the copy is rejected.
func TestParseCasks(t *testing.T) {
	body := `[
	 {"token":"skim","version":"1.7.20","auto_updates":true,
	  "artifacts":[{"app":["Skim.app"]},{"zap":[{"trash":["~/Library/Preferences/net.sourceforge.skim-app.skim.plist"]}]}],
	  "variations":{"arm64_tahoe":{"version":"1.7.19"},"sonoma":{"sha256":"x"},"bad key!":{"version":"9"}}},
	 {"token":"bad token","version":"1.0"},
	 {"token":"x","version":"1.0; rm -rf ~"},
	 {"token":"y","version":"2.0","artifacts":[{"app":["../../evil.app"]},{"app":[{"target":"x"}]}]},
	 {"token":"skim","version":"0.1"}
	]`
	casks, skipped, err := parseCasks([]byte(body), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(casks) != 2 || skipped != 3 {
		t.Fatalf("%d casks, %d skipped: %+v", len(casks), skipped, casks)
	}
	s := casks["skim"]
	if s.Version != "1.7.20" || !s.AutoUpdates || len(s.Apps) != 1 || s.Apps[0] != "Skim.app" || len(s.Variations) != 1 {
		t.Errorf("skim: %+v", s)
	}
	if !s.Brings("net.sourceforge.skim-app.skim") || s.Brings("net.sourceforge") || s.Brings("com.other") {
		t.Errorf("bundle IDs: %v", s.IDs)
	}
	if got := s.Latest(26, "arm64"); got != "1.7.19" {
		t.Errorf("arm64 tahoe: %s", got)
	}
	for _, c := range []struct {
		major int
		arch  string
	}{{26, "amd64"}, {27, "arm64"}, {40, "arm64"}} {
		if got := s.Latest(c.major, c.arch); got != "1.7.20" {
			t.Errorf("%d %s: %s", c.major, c.arch, got)
		}
	}
	if y := casks["y"]; len(y.Apps) != 0 || len(y.IDs) != 0 {
		t.Errorf("y: %+v", y)
	}
	if _, _, err := parseCasks([]byte(body), 10); !errors.Is(err, ErrRejected) {
		t.Errorf("shrunk list: %v", err)
	}
	if _, _, err := parseCasks([]byte(`{"not":"a list"}`), 0); !errors.Is(err, ErrRejected) {
		t.Errorf("not a list: %v", err)
	}
}

// The list is downloaded again only when its ETag changes, and the copy is
// what DB.Casks reads.
func TestSyncCasks(t *testing.T) {
	hits, full := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		full++
		w.Header().Set("ETag", `"v1"`)
		w.Write([]byte(`[{"token":"kid3","version":"3.10.2","artifacts":[{"app":["kid3.app"]}]}]`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: dir + "/data", Config: dir + "/data", Cache: dir + "/cache"})
	if err != nil {
		t.Fatal(err)
	}
	u := NewUpdater(st.Paths.Cache)
	u.HomebrewCaskURL, u.Client = srv.URL, srv.Client()
	for i, want := range []string{"full", "unchanged"} {
		rs, err := u.Run(context.Background(), st, []string{HomebrewCasks}, RunID(time.Now()))
		if err != nil {
			t.Fatal(err)
		}
		var mode string
		for _, r := range rs {
			if r.Name == "homebrew-casks" {
				mode = r.Mode
			}
		}
		if mode != want {
			t.Errorf("run %d: %s, want %s", i, mode, want)
		}
	}
	if full != 1 {
		t.Errorf("%d full downloads", full)
	}
	db := Open(st.Paths.Cache)
	casks, err := db.Casks()
	if err != nil || casks["kid3"].Version != "3.10.2" {
		t.Errorf("%v %+v", err, casks)
	}
	if _, err := db.Lookup(HomebrewCasks, ""); err != nil {
		t.Errorf("lookup: %v", err)
	}
	if _, err := Open(t.TempDir()).Casks(); !errors.Is(err, ErrNotDownloaded) {
		t.Errorf("never downloaded: %v", err)
	}
}

// formulae.brew.sh may answer with a file a little older than the copy: the
// copy stays and it is no error. One much older is rejected.
func TestSyncCasksKeepsTheNewerCopy(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	date, version := now.Add(-10*time.Minute), "2.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"`+version+`"`)
		w.Header().Set("Last-Modified", date.Format(http.TimeFormat))
		w.Write([]byte(`[{"token":"kid3","version":"` + version + `","artifacts":[]}]`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: dir + "/data", Config: dir + "/data", Cache: dir + "/cache"})
	if err != nil {
		t.Fatal(err)
	}
	u := NewUpdater(st.Paths.Cache)
	u.HomebrewCaskURL, u.Client = srv.URL, srv.Client()
	newest := date
	for _, x := range []struct {
		version    string
		date       time.Time
		mode, kept string
	}{
		{"2.0", newest, "full", "2.0"},
		{"1.9", newest.Add(-14 * time.Second), "unchanged", "2.0"},
		{"1.8", newest.Add(-brewLag), "unchanged", "2.0"},
		{"1.7", newest.Add(-brewLag - time.Second), "rejected", "2.0"},
		{"2.1", newest.Add(time.Minute), "full", "2.1"},
	} {
		version, date = x.version, x.date
		rs, err := u.Run(context.Background(), st, []string{HomebrewCasks}, RunID(now))
		if (err != nil) != (x.mode == "rejected") {
			t.Errorf("%s: error %v", x.version, err)
		}
		for _, r := range rs {
			if r.Name == "homebrew-casks" && r.Mode != x.mode {
				t.Errorf("%s: %s, want %s", x.version, r.Mode, x.mode)
			}
		}
		if casks, err := Open(st.Paths.Cache).Casks(); err != nil || casks["kid3"].Version != x.kept {
			t.Errorf("%s: %v, the copy has %s, want %s", x.version, err, casks["kid3"].Version, x.kept)
		}
	}
}

// A copy a little older than the date on record, when the copy itself is
// gone or older than that, is still rejected.
func TestLaggingCopyNeedsTheNewerOne(t *testing.T) {
	at := time.Date(2026, 12, 27, 7, 6, 28, 0, time.UTC)
	wm, older := watermark{NewestModified: at}, at.Add(-time.Minute)
	if !laggingCopy(wm, ecoMeta{Newest: at}, true, older) {
		t.Error("the newer copy is there")
	}
	if laggingCopy(wm, ecoMeta{Newest: at}, false, older) || laggingCopy(wm, ecoMeta{Newest: older}, true, older) {
		t.Error("kept a copy that is not the newer one")
	}
	if laggingCopy(wm, ecoMeta{Newest: at}, true, at) {
		t.Error("the same date is not older")
	}
}
