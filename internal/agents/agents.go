// Package agents checks the configuration of AI coding agents against the
// deterministic rules (A1–A4, M1–M2, H1–H2, K1–K2).
//
// It reads Claude Code's settings (user, managed and those of the watched
// repos), its MCP servers, hooks of its plugins and marketplaces, and the
// MCP servers of Claude Desktop, VS Code, Cursor, Codex and Gemini CLI.
// Every file is untrusted data: size-limited, parsed as data and
// never run. Only what takes effect is checked: Claude Code ignores
// bypassPermissions, skipDangerousModePermissionPrompt and the approval of
// .mcp.json servers in a project's .claude/settings.json, and runs a repo's
// hooks only after the user trusts the folder.
//
// A failure carries the rule, the file and the change to make as text,
// built from parts that were checked first. A token written in these files
// (headers, env, arguments) is never copied into it: that is secret
// scanning, which this is not.
package agents

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/reason"
)

// Env says where to look.
type Env struct {
	Home string
	// Managed is the folder of Claude Code's managed settings, on macOS
	// /Library/Application Support/ClaudeCode; empty to skip it.
	Managed string
	// Repos are the roots of the watched repos.
	Repos []string
}

// Failure is one place where a rule fails.
type Failure struct {
	Rule  string `json:"rule"`           // A1…K2
	Agent string `json:"agent"`          // Claude Code, Cursor…
	Path  string `json:"path"`           // the file
	Repo  string `json:"repo,omitempty"` // the repo root, for a repo's file
	Fix   string `json:"fix"`            // what to change, as text
	// Reason is Fix in a code.
	Reason contract.Reason `json:"reason,omitzero"`
}

// Package is a registry package an MCP server runs with an exact version:
// it is inventoried and matched like any other.
type Package struct {
	Ecosystem string // npm or PyPI
	Name      string
	Version   string
	Agent     string // Claude Code, Cursor, Claude Code plugin "x"…
	Path      string // the file that declares the server
	Repo      string // the repo root, for a repo's file
	Server    string // the server's name in the file
}

// Result of one check.
type Result struct {
	Failures []Failure
	Errors   []string
	// Packages are the pinned packages of the MCP servers; Unpinned counts
	// the servers that run one without an exact version (M1), which cannot
	// be matched.
	Packages []Package
	Unpinned int
	// PluginDirs are the install folders of the enabled Claude Code
	// plugins, for their lockfiles.
	PluginDirs []string
}

const maxFile = 16 << 20 // ~/.claude.json grows with every project: 474 KB measured

// Rules lists every rule, in order.
var Rules = []string{"A1", "A2", "A3", "A4", "M1", "M2", "H1", "H2", "K1", "K2"}

// Check reads every known configuration file and evaluates the rules.
func Check(env Env) Result {
	c := &checker{}
	if env.Home != "" {
		c.claudeUser(env.Home)
		c.otherAgents(env.Home)
	}
	if env.Managed != "" {
		c.claudeSettings(filepath.Join(env.Managed, "managed-settings.json"), "", scopeManaged)
		if doc, ok := c.read(filepath.Join(env.Managed, "managed-mcp.json"), false); ok {
			c.mcpServers("Claude Code", filepath.Join(env.Managed, "managed-mcp.json"), "", "mcpServers", obj(doc["mcpServers"]))
		}
	}
	repos := append([]string(nil), env.Repos...)
	sort.Strings(repos)
	for _, r := range repos {
		c.claudeSettings(filepath.Join(r, ".claude", "settings.json"), r, scopeProject)
		c.claudeSettings(filepath.Join(r, ".claude", "settings.local.json"), r, scopeLocal)
		if doc, ok := c.read(filepath.Join(r, ".mcp.json"), false); ok {
			c.mcpServers("Claude Code", filepath.Join(r, ".mcp.json"), r, "mcpServers", obj(doc["mcpServers"]))
		}
	}
	sort.SliceStable(c.res.Packages, func(i, j int) bool {
		a, b := c.res.Packages[i], c.res.Packages[j]
		return a.Path+"\x00"+a.Server < b.Path+"\x00"+b.Server
	})
	sort.Strings(c.res.PluginDirs)
	c.res.PluginDirs = slices.Compact(c.res.PluginDirs)
	sort.SliceStable(c.res.Failures, func(i, j int) bool {
		a, b := c.res.Failures[i], c.res.Failures[j]
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Fix < b.Fix
	})
	return c.res
}

type checker struct{ res Result }

func (c *checker) fail(rule, agent, path, repo, code string, args ...string) {
	r := reason.New(code, args...)
	c.res.Failures = append(c.res.Failures, Failure{Rule: rule, Agent: agent, Path: path, Repo: repo, Fix: r.Text, Reason: r.Reason})
}

// read parses a JSON file; jsonc allows the comments and trailing commas
// of VS Code's files. A missing file is not an error.
func (c *checker) read(path string, jsonc bool) (map[string]any, bool) {
	b, err := readFile(path)
	if errors.Is(err, fs.ErrNotExist) || err == nil && len(bytes.TrimSpace(b)) == 0 {
		return nil, false
	}
	if err != nil {
		c.res.Errors = append(c.res.Errors, fmt.Sprintf("agents: %s: %v", path, err))
		return nil, false
	}
	if jsonc {
		b = stripJSONC(b)
	}
	var doc map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&doc); err != nil {
		c.res.Errors = append(c.res.Errors, fmt.Sprintf("agents: %s: not a JSON object", path))
		return nil, false
	}
	return doc, true
}

func readFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		if fi, err = os.Stat(path); err != nil {
			return nil, err
		}
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if fi.Size() > maxFile {
		return nil, fmt.Errorf("over %d bytes", maxFile)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = fmt.Errorf("over %d bytes", maxFile)
	}
	return b, err
}

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func strs(v any) []string {
	l, _ := v.([]any)
	var out []string
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// sortedKeys returns the keys of m in order, so failures come out the same
// every run.
func sortedKeys(m map[string]any) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// within reports whether p, symlinks resolved, is inside root.
func within(root, p string) bool {
	rr, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	rp, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(rr, rp)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../") && !filepath.IsAbs(rel)
}
