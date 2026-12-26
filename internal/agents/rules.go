package agents

import (
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/redact"
)

type scope int

const (
	scopeUser    scope = iota // ~/.claude/settings.json
	scopeManaged              // managed-settings.json
	scopeProject              // a repo's .claude/settings.json, shared through git
	scopeLocal                // a repo's .claude/settings.local.json
)

// claudeUser checks the user's own Claude Code files: settings,
// ~/.claude.json (MCP servers of user and local scope) and plugins.
func (c *checker) claudeUser(home string) {
	settings := filepath.Join(home, ".claude", "settings.json")
	doc := c.claudeSettings(settings, "", scopeUser)

	cj := filepath.Join(home, ".claude.json")
	if d, ok := c.read(cj, false); ok {
		c.mcpServers("Claude Code", cj, "", "mcpServers", obj(d["mcpServers"]))
		projects := obj(d["projects"])
		for _, p := range sortedKeys(projects) {
			key := "projects[" + quoted(p, "a project") + "].mcpServers"
			c.mcpServers("Claude Code", cj, "", key, obj(obj(projects[p])["mcpServers"]))
		}
	}

	// Plugins: their hooks and MCP servers take effect like the user's own,
	// unless the plugin is disabled.
	plugins := filepath.Join(home, ".claude", "plugins")
	enabled := obj(doc["enabledPlugins"])
	if d, ok := c.read(filepath.Join(plugins, "installed_plugins.json"), false); ok {
		installed := obj(d["plugins"])
		for _, name := range sortedKeys(installed) {
			if on, ok := enabled[name].(bool); ok && !on {
				continue
			}
			l, _ := installed[name].([]any)
			for _, e := range l {
				dir := str(obj(e)["installPath"])
				if dir == "" || !filepath.IsAbs(dir) || !within(plugins, dir) {
					continue
				}
				agent := "Claude Code plugin " + quoted(name, "")
				c.res.PluginDirs = append(c.res.PluginDirs, dir)
				if h, ok := c.read(filepath.Join(dir, "hooks", "hooks.json"), false); ok {
					c.hooks(agent, filepath.Join(dir, "hooks", "hooks.json"), "", obj(h["hooks"]))
				}
				if m, ok := c.read(filepath.Join(dir, ".mcp.json"), false); ok {
					servers := obj(m["mcpServers"])
					if servers == nil {
						servers = m // a plugin's .mcp.json may list the servers at the top
					}
					c.mcpServers(agent, filepath.Join(dir, ".mcp.json"), "", "mcpServers", servers)
				}
				pj := filepath.Join(dir, ".claude-plugin", "plugin.json")
				if m, ok := c.read(pj, false); ok {
					c.mcpServers(agent, pj, "", "mcpServers", obj(m["mcpServers"]))
					c.hooks(agent, pj, "", obj(obj(m["hooks"])["hooks"]))
				}
			}
		}
	}
	if d, ok := c.read(filepath.Join(plugins, "known_marketplaces.json"), false); ok {
		c.marketplaces(filepath.Join(plugins, "known_marketplaces.json"), "", d)
	}
}

// claudeSettings checks one Claude Code settings file and returns it.
func (c *checker) claudeSettings(path, repo string, s scope) map[string]any {
	doc, ok := c.read(path, false)
	if !ok {
		return nil
	}
	const agent = "Claude Code"
	perms := obj(doc["permissions"])
	if s == scopeUser || s == scopeManaged {
		if str(perms["defaultMode"]) == "bypassPermissions" {
			c.fail("A1", agent, path, repo, "fix_a1")
		}
		if doc["enableAllProjectMcpServers"] == true {
			c.fail("A4", agent, path, repo, "fix_a4")
		}
	}
	if s != scopeProject && doc["skipDangerousModePermissionPrompt"] == true {
		c.fail("A2", agent, path, repo, "fix_a2")
	}
	for _, p := range strs(perms["allow"]) {
		if broadShell(p) {
			c.fail("A3", agent, path, repo, "fix_a3", quotedRule(p))
		}
	}
	// A repo's hooks run only once the user trusts the folder.
	if s == scopeUser || s == scopeManaged {
		c.hooks(agent, path, repo, obj(doc["hooks"]))
		c.marketplaces(path, "extraKnownMarketplaces", obj(doc["extraKnownMarketplaces"]))
	}
	return doc
}

// ---------- A3 ----------

// shellFirst are the first words after which a wildcard runs anything: an
// interpreter, a downloader, sudo or eval.
var shellFirst = []string{"bash", "sh", "zsh", "dash", "ksh", "fish", "python", "python2", "python3", "node", "deno", "bun",
	"ruby", "perl", "php", "osascript", "curl", "wget", "sudo", "eval", "exec", "env", "xargs"}

// harmless are words after an interpreter that only print: node --version:*.
var harmless = []string{"--version", "-v", "-V", "--help", "-h"}

// codeWords make the interpreter run the next argument as code.
var codeWords = []string{"-c", "-e", "-p", "-E", "--eval", "--print", "eval", "exec", "repl"}

// broadShell reports whether a permissions.allow rule allows any shell
// command: Bash, Bash(*), or a wildcard after a first word of shellFirst
// with nothing fixed in between but flags or code words.
func broadShell(rule string) bool {
	if rule == "Bash" {
		return true
	}
	inner, ok := strings.CutPrefix(rule, "Bash(")
	if !ok || !strings.HasSuffix(inner, ")") {
		return false
	}
	inner = strings.TrimSpace(strings.TrimSuffix(inner, ")"))
	if inner == "*" || inner == ":*" || inner == "" {
		return true
	}
	if p, ok := strings.CutSuffix(inner, ":*"); ok {
		inner = p + " *"
	}
	words := strings.Fields(inner)
	if len(words) == 0 {
		return false
	}
	first := filepath.Base(strings.TrimSuffix(words[0], "*"))
	if !slices.Contains(shellFirst, first) {
		return false
	}
	if strings.HasSuffix(words[0], "*") {
		return true // python3*
	}
	for _, w := range words[1:] {
		if strings.Contains(w, "*") {
			return true
		}
		switch {
		case slices.Contains(harmless, w):
			return false
		case slices.Contains(codeWords, w), strings.HasPrefix(w, "-"):
			continue
		}
		return false // a fixed subcommand, script or URL
	}
	return false
}

// ---------- M1, M2 ----------

// mcpServers checks a map of MCP servers. key is where it sits in the file.
func (c *checker) mcpServers(agent, path, repo, key string, servers map[string]any) {
	for _, name := range sortedKeys(servers) {
		s := obj(servers[name])
		if s == nil {
			continue
		}
		label := quoted(name, `"…"`)
		if u := firstString(s, "url", "httpUrl", "serverUrl"); u != "" {
			if host, plain := cleartext(u); plain {
				c.fail("M2", agent, path, repo, "fix_m2", label, key, host)
			}
		}
		spec, ok := mcpPackage(str(s["command"]), strs(s["args"]))
		switch {
		case !ok:
		case spec.version == "":
			c.res.Unpinned++
			c.fail("M1", agent, path, repo, "fix_m1", label, key, spec.show, spec.runner)
		case nameRe.MatchString(name) && redact.String(spec.name) == spec.name:
			c.res.Packages = append(c.res.Packages, Package{Ecosystem: spec.eco, Name: spec.name, Version: spec.version,
				Agent: agent, Path: path, Repo: repo, Server: name})
		}
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := str(m[k]); s != "" {
			return s
		}
	}
	return ""
}

var (
	npmSpecRe   = regexp.MustCompile(`^((?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*)(?:@(.+))?$`)
	pySpecRe    = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[A-Za-z0-9,._-]+\])?(?:(==|@)(.+))?$`)
	exactVerRe  = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){0,3}([-.+]?[0-9A-Za-z.]+)?$`)
	npmExactRe  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	valueFlags  = []string{"-p", "--package", "--from", "--spec", "--python", "--with", "--index-url", "--registry", "-c", "--call"}
	pkgFlags    = []string{"-p", "--package", "--from", "--spec"}
	npmRunners  = []string{"npx", "bunx"}
	pyRunners   = []string{"uvx"}
	dlxManagers = []string{"pnpm", "yarn"}
)

// mcpSpec is the registry package an MCP server's command fetches.
type mcpSpec struct {
	eco, name string
	version   string // exact, or "" when it takes whatever was published last
	runner    string
	show      string // the spec as it may be shown
}

// mcpPackage finds the package an MCP server's command fetches on every
// start: npx, bunx, pnpm dlx, yarn dlx, uvx or pipx run.
func mcpPackage(command string, args []string) (mcpSpec, bool) {
	cmd := filepath.Base(command)
	py := false
	switch {
	case slices.Contains(npmRunners, cmd):
	case slices.Contains(pyRunners, cmd):
		py = true
	case slices.Contains(dlxManagers, cmd) && len(args) > 0 && args[0] == "dlx":
		cmd, args = cmd+" dlx", args[1:]
	case cmd == "pipx" && len(args) > 0 && args[0] == "run":
		cmd, args, py = "pipx run", args[1:], true
	default:
		return mcpSpec{}, false
	}
	spec := ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		if f, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "--") {
			if slices.Contains(pkgFlags, f) {
				spec = v
				break
			}
			continue
		}
		if slices.Contains(valueFlags, a) {
			if slices.Contains(pkgFlags, a) && i+1 < len(args) {
				spec = args[i+1]
				break
			}
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		spec = a
		break
	}
	if spec == "" || strings.ContainsAny(spec, "/\\$ ") && !strings.HasPrefix(spec, "@") || strings.HasPrefix(spec, ".") {
		return mcpSpec{}, false // a path, a URL or a variable: not a registry package
	}
	if py {
		m := pySpecRe.FindStringSubmatch(spec)
		if m == nil {
			return mcpSpec{}, false
		}
		s := mcpSpec{eco: "PyPI", name: m[1], runner: cmd, show: show(spec, m[1])}
		if m[3] != "" && m[4] != "latest" && exactVerRe.MatchString(m[4]) {
			s.version = m[4]
		}
		return s, true
	}
	if strings.Count(spec, "/") > 1 {
		return mcpSpec{}, false
	}
	m := npmSpecRe.FindStringSubmatch(strings.ToLower(spec))
	if m == nil {
		return mcpSpec{}, false
	}
	s := mcpSpec{eco: "npm", name: m[1], runner: cmd, show: show(spec, m[1])}
	if npmExactRe.MatchString(m[2]) {
		s.version = m[2]
	}
	return s, true
}

// show is the package spec when it is short, plain and not token-shaped,
// else the name if that is, else a placeholder.
func show(spec, name string) string {
	for _, s := range []string{spec, name} {
		if len(s) <= 80 && plainRe.MatchString(s) && redact.String(s) == s {
			return s
		}
	}
	return "a package"
}

var plainRe = regexp.MustCompile(`^[A-Za-z0-9@/._~=\[\],-]+$`)

// cleartext reports whether a URL is http:// to a host that is not this
// machine, and the host to show.
func cleartext(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || host == "0.0.0.0" {
		return "", false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return "", false
	}
	if !hostRe.MatchString(host) {
		host = "another host"
	}
	return host, true
}

var hostRe = regexp.MustCompile(`^[a-z0-9.:-]{1,253}$`)

// ---------- H1, H2 ----------

// hooks checks a map of hook events, each a list of matchers with hooks.
func (c *checker) hooks(agent, path, repo string, events map[string]any) {
	for _, ev := range sortedKeys(events) {
		groups, _ := events[ev].([]any)
		label := quoted(ev, `"…"`)
		for _, g := range groups {
			hs, _ := obj(g)["hooks"].([]any)
			for _, h := range hs {
				hm := obj(h)
				switch str(hm["type"]) {
				case "command", "":
					if runsDownloaded(str(hm["command"])) {
						c.fail("H1", agent, path, repo, "fix_h1", label)
					}
				case "http":
					if host, plain := cleartext(str(hm["url"])); plain {
						c.fail("H2", agent, path, repo, "fix_h2", label, host)
					}
				}
			}
		}
	}
}

var (
	evalRe      = regexp.MustCompile(`(^|[\s;&|(` + "`" + `])eval\s`)
	interpreter = `(sudo\s+)?(\S*/)?(ba|z|da|k|fi)?sh|python[0-9.]*|node|perl|ruby|bun|deno|osascript`
	pipeRunRe   = regexp.MustCompile(`\b(curl|wget)\b[^;&]*\|\s*(` + interpreter + `)\b`)
	substRunRe  = regexp.MustCompile(`\b(` + interpreter + `)\b[^;&|]*(<\(|\$\(|` + "`" + `)\s*(curl|wget)\b`)
)

// runsDownloaded reports whether a hook command chains a downloader into
// an interpreter or uses eval.
func runsDownloaded(cmd string) bool {
	return evalRe.MatchString(cmd) || pipeRunRe.MatchString(cmd) || substRunRe.MatchString(cmd)
}

// ---------- K1, K2 ----------

const officialMarketplace = "claude-plugins-official"

// marketplaces checks known marketplaces: a map of name to its entry, with
// source and autoUpdate.
func (c *checker) marketplaces(path, key string, ms map[string]any) {
	const agent = "Claude Code"
	in := key
	if in == "" {
		in = filepath.Base(path)
	}
	for _, name := range sortedKeys(ms) {
		m := obj(ms[name])
		if m == nil {
			continue
		}
		label := quoted(name, `"…"`)
		if name != officialMarketplace && m["autoUpdate"] == true {
			c.fail("K1", agent, path, "", "fix_k1", label, in)
		}
		src := obj(m["source"])
		for _, k := range []string{"url", "repo"} {
			u := strings.ToLower(str(src[k]))
			for _, scheme := range []string{"http://", "git://"} {
				if strings.HasPrefix(u, scheme) {
					c.fail("K2", agent, path, "", "fix_k2", label, in, scheme)
				}
			}
		}
	}
}

// ---------- other agents ----------

// otherAgents checks the MCP servers of the other agents.
func (c *checker) otherAgents(home string) {
	as := filepath.Join(home, "Library", "Application Support")
	for _, f := range []struct{ agent, path, key string }{
		{"Claude Desktop", filepath.Join(as, "Claude", "claude_desktop_config.json"), "mcpServers"},
		{"Cursor", filepath.Join(home, ".cursor", "mcp.json"), "mcpServers"},
		{"Gemini CLI", filepath.Join(home, ".gemini", "settings.json"), "mcpServers"},
	} {
		if d, ok := c.read(f.path, false); ok {
			c.mcpServers(f.agent, f.path, "", f.key, obj(d[f.key]))
		}
	}
	vs := filepath.Join(as, "Code", "User")
	if d, ok := c.read(filepath.Join(vs, "mcp.json"), true); ok {
		c.mcpServers("VS Code", filepath.Join(vs, "mcp.json"), "", "servers", obj(d["servers"]))
	}
	if d, ok := c.read(filepath.Join(vs, "settings.json"), true); ok {
		c.mcpServers("VS Code", filepath.Join(vs, "settings.json"), "", "mcp.servers", obj(obj(d["mcp"])["servers"]))
	}
	codex := filepath.Join(home, ".codex", "config.toml")
	b, err := readFile(codex)
	switch {
	case err == nil:
		c.mcpServers("Codex", codex, "", "mcp_servers", codexServers(b))
	case !isNotExist(err):
		c.res.Errors = append(c.res.Errors, "agents: "+codex+": "+err.Error())
	}
}

// ---------- shown values ----------

var nameRe = regexp.MustCompile(`^[A-Za-z0-9 ._@:/~-]{1,128}$`)

var ruleRe = regexp.MustCompile(`^Bash(\([A-Za-z0-9 ._:*/@=~-]{0,80}\))?$`)

// quotedRule is a permission rule as it may be shown.
func quotedRule(r string) string {
	if ruleRe.MatchString(r) {
		return `"` + r + `"`
	}
	return `"Bash(…)"`
}

// quoted is a name from a file as it may be shown: quoted when plain and
// short, else the fallback.
func quoted(s, fallback string) string {
	if nameRe.MatchString(s) {
		return `"` + s + `"`
	}
	return fallback
}
