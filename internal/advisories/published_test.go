package advisories

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPublishedLists(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var asked []string
	broken := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		asked = append(asked, r.URL.String()+" "+string(body))
		mu.Unlock()
		if broken {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		q := r.URL.Query()
		switch r.URL.Path {
		case "/pypi":
			if strings.Contains(string(body), "changelog_last_serial") {
				fmt.Fprint(w, `<?xml version='1.0'?><methodResponse><params><param><value><int>100</int></value></param></params></methodResponse>`)
				return
			}
			row := func(name, version, action string, serial int) string {
				v := "<nil/>"
				if version != "" {
					v = "<string>" + version + "</string>"
				}
				return fmt.Sprintf(`<value><array><data><value><string>%s</string></value><value>%s</value><value><int>%d</int></value><value><string>%s</string></value><value><int>%d</int></value></data></array></value>`,
					name, v, now.Add(-time.Hour).Unix(), action, serial)
			}
			fmt.Fprint(w, `<methodResponse><params><param><value><array><data>`+
				row("My_Package", "1.0", "new release", 101)+row("My_Package", "1.0", "add py3 file x.whl", 102)+
				row("gone", "", "remove project", 103)+row("bad name", "1.0", "new release", 104)+
				`</data></array></value></param></params></methodResponse>`)
		case "/go":
			since, err := time.Parse(time.RFC3339Nano, q.Get("since"))
			if err != nil {
				t.Errorf("since: %v", err)
			}
			// The first part is a full page that ends past it.
			n := goIndexPage
			if since.After(now.Add(-3 * time.Hour)) {
				n = 0
			}
			for i := range n {
				v := fmt.Sprintf("v1.0.%d", i)
				if i == 1 {
					v = "v0.0.0-20261228100000-37244ccb4ebf"
				}
				fmt.Fprintf(w, `{"Path":"example.com/m","Version":%q,"Timestamp":%q}`+"\n", v, now.Add(-3*time.Hour).Add(time.Duration(i)*time.Second).Format(time.RFC3339Nano))
			}
		case "/gems":
			if q.Get("page") == "1" {
				at := now.Add(-time.Hour).Format(time.RFC3339Nano)
				fmt.Fprintf(w, `[{"name":"g","version":"2.0.0","version_created_at":%q},{"name":"g","version":"2.0.0","version_created_at":%q}]`, at, at)
			} else {
				fmt.Fprint(w, "[]")
			}
		}
	}))
	defer srv.Close()
	cache := t.TempDir()
	u := NewUpdater(cache)
	u.Client, u.PublishedDays = srv.Client(), 7
	u.PyPIURL, u.GoIndexURL, u.RubyGemsURL = srv.URL+"/pypi", srv.URL+"/go", srv.URL+"/gems"
	u.Now = func() time.Time { return now.Add(-3 * time.Hour) }
	sync := func(eco string) Result {
		t.Helper()
		asked = nil
		return u.syncPublished(context.Background(), eco)
	}
	// The first time it only notes where each list is.
	for _, eco := range PublishedEcosystems {
		if r := sync(eco); r.Err != nil || r.Mode != "unchanged" {
			t.Errorf("%s, first: %+v", eco, r)
		}
		if want := map[string]int{"PyPI": 1}[eco]; len(asked) != want {
			t.Errorf("%s, first: asked %v", eco, asked)
		}
	}
	u.Now = func() time.Time { return now }

	// A failure keeps the place.
	broken = true
	for _, eco := range PublishedEcosystems {
		if r := sync(eco); r.Err == nil || r.Mode != "error" {
			t.Errorf("%s, down: %+v", eco, r)
		}
	}
	broken = false
	for eco, want := range map[string]int{"PyPI": 1, "Go": goIndexPage - 1, "RubyGems": 2} {
		if r := sync(eco); r.Err != nil || r.Records != want {
			t.Errorf("%s: %+v, want %d records", eco, r, want)
		}
	}
	d := ReadPublished(cache, PublishedEcosystems, now.Add(-7*24*time.Hour))
	for _, c := range []struct {
		eco, name, version string
		known              bool
	}{
		{"PyPI", "my-package", "1.0", true}, {"PyPI", "gone", "1.0", false}, {"PyPI", "bad", "name", false},
		{"Go", "example.com/m", "1.0.5", true}, {"Go", "example.com/m", "v1.0.5", true}, {"Go", "example.com/m", "9.0.0", false},
		// A commit has its date in it, whatever the list says.
		{"Go", "example.com/other", "0.0.0-20261227100000-37244ccb4ebf", true},
		{"RubyGems", "g", "2.0.0", true}, {"PyPI", "g", "2.0.0", false},
	} {
		if at, ok := d.Of(c.eco, c.name, c.version); ok != c.known || ok && now.Sub(at) > 48*time.Hour {
			t.Errorf("%s %s %s: %v %v", c.eco, c.name, c.version, at, ok)
		}
	}

	// After weeks without an update it goes back three days, no further.
	u.Now = func() time.Time { return now.AddDate(0, 0, 20) }
	if sync("Go"); len(asked) == 0 || !strings.Contains(strings.Join(asked, " "), "since="+now.AddDate(0, 0, 17).Format("2006-01-02")) {
		t.Errorf("weeks later: %v", asked)
	}
	if left, _ := filepath.Glob(filepath.Join(cache, publishedDir, "Go", "2026-12-28.gz")); len(left) != 0 {
		t.Error("an old day is still there")
	}

	// A damaged copy leaves releases without a date, and nothing else.
	os.WriteFile(filepath.Join(cache, publishedDir, "PyPI", "2026-12-29.gz"), []byte("no"), 0o600)
	ReadPublished(cache, PublishedEcosystems, now)
	if _, err := parseXMLRPC([]byte(`<methodResponse><fault><value/></fault></methodResponse>`)); err == nil || errors.Is(err, io.EOF) {
		t.Error("a fault passed for an answer")
	}
}
