package advisories

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// checkRedirect lets a source move, as GitHub's downloads do, but only over
// HTTPS and never to this Mac or a private network.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refused a redirect to %s without HTTPS", req.URL.Host)
	}
	host := strings.ToLower(strings.TrimSuffix(req.URL.Hostname(), "."))
	ip := net.ParseIP(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		ip != nil && !(ip.IsGlobalUnicast() && !ip.IsPrivate()) {
		return fmt.Errorf("refused a redirect to %s, a local address", host)
	}
	return nil
}
