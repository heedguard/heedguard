package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/inventory"
)

// The lockfiles of the enabled Claude Code plugins and the packages of the
// MCP servers pinned to a version are inventoried; unpinned servers are
// not verifiable.
func TestMCPAndPlugins(t *testing.T) {
	home := t.TempDir()
	write := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plugins := filepath.Join(home, ".claude", "plugins")
	dir := filepath.Join(plugins, "cache", "m", "p", "1.0.0")
	lock, err := os.ReadFile(filepath.Join("..", "..", "testdata", "corpus", "npm", "malicious", "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "package-lock.json"), string(lock))
	write(filepath.Join(plugins, "installed_plugins.json"), `{"version":2,"plugins":{"p@m":[{"installPath":"`+dir+`"}]}}`)
	write(filepath.Join(dir, ".mcp.json"), `{"mcpServers":{"s":{"command":"npx","args":["-y","axios@1.14.1"]}}}`)
	write(filepath.Join(home, ".claude.json"), `{"mcpServers":{"l":{"command":"uvx","args":["mcp-x@latest"]}}}`)

	in := Collect(inventory.Env{Home: home}, contract.Config{}, "test", time.Now())
	if len(in.Errors) > 0 {
		t.Fatalf("errors: %v", in.Errors)
	}
	fromLock, mcp := 0, ""
	for _, p := range in.Packages {
		switch {
		case p.Source == "npm-lockfile" && strings.HasSuffix(p.Path, "/cache/m/p/1.0.0/package-lock.json"):
			fromLock++
			if p.Repo != "" {
				t.Errorf("%s: repo %q", p.Name, p.Repo)
			}
		case p.Source == "mcp-server":
			mcp = p.Ecosystem + " " + p.Name + " " + p.Version + " " + p.Owner + " " + p.Manager
		}
	}
	if fromLock == 0 {
		t.Errorf("no packages from the plugin's lockfile: %+v", in.Packages)
	}
	if mcp != `npm axios 1.14.1 s Claude Code plugin "p@m"` {
		t.Errorf("MCP package: %q", mcp)
	}
	if len(in.NotVerif) != 1 || in.NotVerif[0].Check != "mcp:unpinned" || in.NotVerif[0].Detail != "1 MCP servers" {
		t.Errorf("not verifiable: %+v", in.NotVerif)
	}
}
