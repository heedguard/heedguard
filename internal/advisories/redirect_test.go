package advisories

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckRedirect(t *testing.T) {
	for url, ok := range map[string]bool{
		"https://release-assets.githubusercontent.com/x?sig=1": true,
		"https://8.8.8.8/x":        true,
		"http://osv.example/x":     false,
		"file:///etc/passwd":       false,
		"https://localhost/x":      false,
		"https://printer.local/x":  false,
		"https://127.0.0.1:8443/x": false,
		"https://192.168.1.1/x":    false,
		"https://169.254.1.1/x":    false,
		"https://[::1]/x":          false,
		"https://[fd00::1]/x":      false,
	} {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkRedirect(req, nil); (err == nil) != ok {
			t.Errorf("%s: %v", url, err)
		}
	}
}

// The updater's own client applies it, to a redirect like this one.
func TestUpdaterRefusesPlainRedirect(t *testing.T) {
	hit := false
	to := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer to.Close()
	from := httptest.NewServer(http.RedirectHandler(to.URL, http.StatusFound))
	defer from.Close()
	u := NewUpdater(t.TempDir())
	_, err := u.get(t.Context(), from.URL, nil)
	if err == nil || hit || !strings.Contains(err.Error(), "without HTTPS") {
		t.Errorf("followed: %v, %v", hit, err)
	}
}
