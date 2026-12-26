package match

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/store"
)

// TestNoNetwork runs a match against a real advisory cache inside
// sandbox-exec with every network operation denied: the match reads only
// local files (the inventory never leaves the machine).
func TestNoNetwork(t *testing.T) {
	if cache := os.Getenv("HEEDGUARD_SANDBOXED_CACHE"); cache != "" {
		matchInSandbox(t, cache)
		return
	}
	sb, err := exec.LookPath("sandbox-exec")
	if err != nil {
		t.Skip("sandbox-exec not available")
	}

	// A cache built through the real updater, from a local fake of OSV.
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	for id, fix := range map[string]string{"GHSA-aaaa-bbbb-cccc": "4.17.21", "GHSA-dddd-eeee-ffff": "1.0.0"} {
		w, _ := zw.Create(id + ".json")
		name := map[string]string{"4.17.21": "lodash", "1.0.0": "left-pad"}[fix]
		json.NewEncoder(w).Encode(map[string]any{
			"id": id, "modified": "2026-12-01T00:00:00Z",
			"affected": []any{map[string]any{"package": map[string]string{"ecosystem": "npm", "name": name},
				"ranges": []any{map[string]any{"type": "SEMVER", "events": []any{map[string]string{"introduced": "0"}, map[string]string{"fixed": fix}}}}}},
		})
	}
	zw.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/npm/all.zip" {
			w.Write(zb.Bytes())
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	dir := t.TempDir()
	st, err := store.New(store.Paths{Data: filepath.Join(dir, "data"), Config: filepath.Join(dir, "data"), Cache: filepath.Join(dir, "cache")})
	if err != nil {
		t.Fatal(err)
	}
	u := advisories.NewUpdater(st.Paths.Cache)
	u.CVEListBase = "" // no list of every CVE
	u.OSVBase, u.KEVURL, u.Client = srv.URL, srv.URL+"/kev.json", srv.Client()
	rs, _ := u.Run(context.Background(), st, []string{"npm"}, advisories.RunID(time.Now()))
	if rs[0].Mode != "full" || rs[0].Err != nil {
		t.Fatalf("update: %+v", rs[0])
	}
	srv.Close()

	cmd := exec.Command(sb, "-p", "(version 1)(allow default)(deny network*)", os.Args[0], "-test.run=^TestNoNetwork$", "-test.count=1")
	cmd.Env = append(os.Environ(), "HEEDGUARD_SANDBOXED_CACHE="+st.Paths.Cache)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("sandboxed run: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("PASS")) {
		t.Fatalf("sandboxed run did not pass:\n%s", out)
	}
}

func matchInSandbox(t *testing.T, cache string) {
	// The sandbox is in force: a connection, even to this machine, fails.
	if l, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		l.Close()
		t.Fatal("network allowed inside the sandbox")
	}
	res := Run(advisories.Open(cache), Input{Now: t0, Packages: []Package{
		pkg("npm", "lodash", "4.17.20", "/p/package-lock.json"),
		pkg("npm", "left-pad", "1.3.0", "/p/package-lock.json"),
	}})
	if len(res.Errors) != 0 || len(res.Matches) != 1 || res.Matches[0].Package != "lodash" {
		t.Fatalf("%v %v", strs(res.Matches), res.Errors)
	}
}
