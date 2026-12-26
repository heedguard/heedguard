package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/schedule"
	"github.com/heedguard/heedguard/internal/status"
	"github.com/heedguard/heedguard/internal/store"
)

// writeCVEList writes a copy of the list with the same records in every
// shard, so that it need not know which one each goes in.
func writeCVEList(t *testing.T, cache string, list ...*contract.CVEInfo) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, e := range list {
		if err := json.NewEncoder(zw).Encode(e); err != nil {
			t.Fatal(err)
		}
	}
	zw.Close()
	dir := filepath.Join(cache, "cvelist")
	os.MkdirAll(dir, 0o700)
	files := map[string][]byte{"meta.json": fmt.Appendf(nil, `{"format":1,"records":%d}`, len(list))}
	for i := range 64 {
		files[fmt.Sprintf("%02d.jsonl.gz", i)] = buf.Bytes()
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckAnyCVE(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "d"), Cache: filepath.Join(dir, "c")})
	if err != nil {
		t.Fatal(err)
	}
	oldStore, oldUpd := openStore, newUpdater
	t.Cleanup(func() { openStore, newUpdater = oldStore, oldUpd })
	openStore = func() (*store.Store, error) { return st, nil }
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.NotFound(w, r)
	}))
	defer srv.Close()
	newUpdater = func(cache string) *advisories.Updater {
		u := advisories.NewUpdater(cache)
		u.CVEListBase, u.Client = srv.URL, srv.Client()
		return u
	}
	check := func(args ...string) (contract.Check, string) {
		t.Helper()
		var js, out, errOut bytes.Buffer
		code := Run(append([]string{"check", "--json"}, args...), &js, &errOut)
		if code2 := Run(append([]string{"check"}, args...), &out, &errOut); code != status.Stale || code2 != code {
			t.Errorf("%v: %d %d %s", args, code, code2, errOut.String())
		}
		var c contract.Check
		if err := json.Unmarshal(js.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		// Wrapping apart.
		text := strings.Join(strings.Fields(out.String()), " ")
		if c.Answer.Result != contract.AnswerUnknown || strings.Contains(text, "It does not affect you") || strings.Contains(text, "It affects you") {
			t.Errorf("%v: %+v\n%s", args, c.Answer, text)
		}
		return c, text
	}

	if c, text := check("CVE-2026-1001"); c.Answer.Reason != "no_list" || !strings.Contains(text, "heedguard update --cves") {
		t.Errorf("%+v\n%s", c.Answer, text)
	}
	writeCVEList(t, st.Paths.Cache,
		&contract.CVEInfo{ID: "CVE-2026-1001", Severity: "CRITICAL", Score: 9.8, Published: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
			Products: []contract.CVEProduct{{Vendor: "acme", Product: "Front End Users", Versions: []string{"<= 3.2.35"}}}},
		&contract.CVEInfo{ID: "CVE-2026-1002", Rejected: true},
		&contract.CVEInfo{ID: "CVE-2026-1003"})
	c, text := check("cve-2026-1001")
	if c.Answer.Reason != "not_covered" || c.Known || c.CVE == nil {
		t.Errorf("%+v", c)
	}
	for _, want := range []string{"cannot check whether it affects you", "acme Front End Users: <= 3.2.35", "Severity: critical (CVSS 9.8)", "Published: 2026-12-15", "https://www.cve.org/CVERecord?id=CVE-2026-1001"} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in\n%s", want, text)
		}
	}
	if c, text := check("CVE-2026-1002"); c.Answer.Reason != "rejected" || !strings.Contains(text, "was rejected") {
		t.Errorf("%+v\n%s", c.Answer, text)
	}
	if _, text := check("CVE-2026-1003"); !strings.Contains(text, "names no product") {
		t.Error(text)
	}
	if c, text := check("CVE-2026-9999"); c.Answer.Reason != "not_listed" || c.CVE != nil || !strings.Contains(text, "does not exist, or it is too recent") {
		t.Errorf("%+v\n%s", c.Answer, text)
	}
	if c, _ := check("GHSA-aaaa-bbbb-cccc"); c.Answer.Reason != "not_in_copy" {
		t.Errorf("%+v", c.Answer)
	}
	if requests != 0 {
		t.Errorf("asking made %d requests", requests)
	}

	// Off: the next update deletes the copy, and asks nobody.
	var out bytes.Buffer
	if code := Run([]string{"config", "set", "checks.all_cves", "false"}, &out, &out); code != ExitOK {
		t.Fatal(out.String())
	}
	if c, _ := check("CVE-2026-1001"); c.Answer.Reason != "list_off" {
		t.Errorf("%+v", c.Answer)
	}
	if !syncCVEs(st, "R-1", true, &out, &out) || requests != 0 {
		t.Errorf("%d requests\n%s", requests, out.String())
	}
	if _, have, _ := advisories.FindCVE(st.Paths.Cache, "CVE-2026-1001"); have {
		t.Error("the copy is still there")
	}
}

// The scheduled run downloads the whole list only on power, and a failure
// neither changes its exit code nor makes the advisories out of date.
func TestRunCVEList(t *testing.T) {
	e := newRunEnv(t)
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	base := newUpdater
	newUpdater = func(cache string) *advisories.Updater {
		u := base(cache)
		u.CVEListBase = srv.URL
		return u
	}
	e.power = schedule.Power{Known: true, OnBattery: true, Percent: 80}
	e.run()
	if len(asked) != 0 {
		t.Errorf("on battery: %v", asked)
	}
	e.now = e.now.Add(7 * time.Hour)
	e.power = schedule.Power{Known: true, Percent: 100}
	_, _, errOut := e.run()
	if len(asked) != 1 || asked[0] != "/latest" || !strings.Contains(errOut, "list of CVEs") {
		t.Errorf("on power: %v\n%s", asked, errOut)
	}
	if u := newUpdater(e.st.Paths.Cache); u.SyncCVEList(context.Background(), false).Err != nil {
		t.Error("without a copy, a run that may not download it asks for it")
	}
}
