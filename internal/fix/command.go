package fix

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/module"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/depscope"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/reason"
)

// shell is a command before it becomes text: the fix templates
// are a fixed program and flags, plus quoted arguments. Commands of one
// site that share template, folder and flags merge into one with every
// argument.
type shell struct {
	template string
	dir      string   // "" for commands that do not cd (brew, global npm)
	base     []string // program and flags, all literal or quoted
	flag     string   // literal, before every argument: an option that takes one
	args     []arg
	suffix   string // literal, such as " && go mod tidy"
}

// arg is a package argument: name, or name, separator and version.
type arg struct{ eco, name, sep, version string }

// Templates whose text is pasted into a file, not run in a shell.
const (
	YarnResolutions  = "yarn-resolutions"
	BunOverrides     = "bun-overrides"
	RequirementsLine = "requirements-line"
	// MCPPin is the package spec to write in an MCP server's arguments.
	MCPPin = "mcp-pin"
)

// IsShell says whether a command of the template is run in a shell; the
// others are text to paste into a file.
func IsShell(template string) bool {
	switch template {
	case YarnResolutions, BunOverrides, RequirementsLine, MCPPin:
		return false
	}
	return true
}

func (a arg) String() string { return quote(a.name + a.sep + a.version) }

func (s shell) text() string {
	var b strings.Builder
	if s.dir != "" {
		b.WriteString("cd -- " + quote(s.dir) + " && ")
	}
	parts := append([]string{}, s.base...)
	for _, a := range s.args {
		if s.flag != "" {
			parts = append(parts, s.flag)
		}
		parts = append(parts, a.String())
	}
	b.WriteString(strings.Join(parts, " "))
	b.WriteString(s.suffix)
	return b.String()
}

func (s shell) key() string {
	return s.template + "\x00" + s.dir + "\x00" + strings.Join(s.base, " ") + "\x00" + s.flag + "\x00" + s.suffix
}

// command builds the command of a location from its plan, or says why
// there is none.
func command(loc Location, p Plan) (*shell, *contract.Command, reason.Reason) {
	sh, text, why := build(loc, p)
	switch {
	case why.Text != "":
		return nil, nil, why
	case sh != nil:
		return sh, &contract.Command{Template: sh.template, Text: sh.text()}, reason.Reason{}
	case text != nil:
		text.Paste = !IsShell(text.Template)
		return nil, text, reason.Reason{}
	}
	return nil, nil, reason.Reason{}
}

// build returns a shell command, or a text to paste (a line or a block for
// a file), or the reason for neither.
func build(loc Location, p Plan) (*shell, *contract.Command, reason.Reason) {
	switch p.Kind {
	case None:
		return nil, nil, reason.New("no_fix")
	case Range:
		if loc.Format == "cargo" {
			return nil, nil, reason.New("cargo_incompatible", loc.Name, p.Fixed, loc.Version, p.DependsOn)
		}
		if who := requiredAgainst(loc, p.Fixed); loc.Entry.Relation == depscope.Direct && len(who) > 0 {
			return nil, nil, reason.New("required_by", loc.Name, p.Fixed, strings.Join(who, ", "))
		}
		if p.DependsOn != "" {
			return nil, nil, reason.New("range_parent", loc.Name, p.Fixed, p.DependsOn)
		}
		return nil, nil, reason.New("range", loc.Name, p.Fixed)
	case Unknown:
		switch {
		case loc.Source == "pypi-installed":
			return nil, nil, reason.New("python_env")
		case loc.Source == "go-binary" && loc.Name == "stdlib":
			return nil, nil, reason.New("go_stdlib_binary", p.Fixed)
		case loc.Source == "go-binary":
			return nil, nil, reason.New("go_binary")
		case strings.HasPrefix(loc.Format, "pnpm") || loc.Format == "uv":
			return nil, nil, reason.New("lockfile_ranges", loc.Format)
		}
		return nil, nil, reason.New("lockfile_relation")
	}

	eco := loc.Ecosystem
	if loc.Source == "runtime" {
		return runtimeCommand(loc, p)
	}
	if t, ok := serverTemplates[loc.Source]; ok {
		return serverCommand(loc, p, t)
	}
	if eco == "macOS" || eco == "Safari" {
		// Software Update installs them; the tool never runs it.
		if err := checkVersion(eco, p.Fixed); err != nil {
			return nil, nil, reason.From(err)
		}
		if eco == "Safari" {
			return nil, nil, reason.New("update_safari", p.Fixed)
		}
		return nil, nil, reason.New("update_macos", p.Fixed)
	}
	if err := checkName(eco, loc.Name); err != nil {
		return nil, nil, reason.From(err)
	}
	if eco != "Homebrew" {
		if err := checkVersion(eco, p.Fixed); err != nil {
			return nil, nil, reason.From(err)
		}
	}

	switch loc.Source {
	case "homebrew-formula":
		f := loc.Name
		if loc.Tap != "" && loc.Tap != "homebrew/core" {
			f = loc.Tap + "/" + loc.Name
		}
		if err := checkName("Homebrew", f); err != nil {
			return nil, nil, reason.From(err)
		}
		// With the fixed version already beside it, upgrading does nothing:
		// what is left is removing the old one.
		if newer := newerFormula(loc, p.Fixed); newer != "" {
			if loc.Kept {
				return nil, nil, reason.New("formula_kept", loc.Name, newer, loc.Version)
			}
			return &shell{template: "brew-cleanup", base: []string{"brew", "cleanup"}, args: []arg{{"Homebrew", f, "", ""}}}, nil, reason.Reason{}
		}
		return &shell{template: "brew-upgrade", base: []string{"brew", "upgrade"}, args: []arg{{"Homebrew", f, "", ""}}}, nil, reason.Reason{}
	case "npm-global":
		at := []arg{{eco, loc.Name, "@", p.Fixed}}
		switch loc.Manager {
		case "volta":
			return &shell{template: "volta-install", base: []string{"volta", "install"}, args: at}, nil, reason.Reason{}
		case "nvm":
			return nil, nil, reason.New("nvm_install", loc.Name, p.Fixed)
		}
		return &shell{template: "npm-install-global", base: []string{"npm", "install", "-g"}, args: at}, nil, reason.Reason{}
	}

	switch loc.Source {
	case "pipx":
		if err := checkName("PyPI", loc.Owner); err != nil {
			return nil, nil, reason.New("bad_pipx")
		}
		if loc.Entry.Relation == depscope.Direct {
			// pipx upgrade goes to the newest release, past the fix.
			return &shell{template: "pipx-upgrade", base: []string{"pipx", "upgrade", quote(loc.Owner)}}, nil, reason.Reason{}
		}
		return &shell{template: "pipx-runpip-install", base: []string{"pipx", "runpip", quote(loc.Owner), "install"},
			args: []arg{{eco, loc.Name, "==", p.Fixed}}}, nil, reason.Reason{}
	case "uv-tool":
		if err := checkName("PyPI", loc.Owner); err != nil {
			return nil, nil, reason.New("bad_package")
		}
		// uv tool upgrade keeps the limits the tool was installed with, and
		// with one that leaves the fix out it changes nothing and gives no
		// error. Asking for the fixed version or later makes it fail then
		// (checked with uv 0.14.0).
		if loc.Entry.Relation == depscope.Direct {
			return &shell{template: "uv-tool-upgrade", base: []string{"uv", "tool", "upgrade"}, args: []arg{{eco, loc.Name, ">=", p.Fixed}}}, nil, reason.Reason{}
		}
		return &shell{template: "uv-tool-upgrade-package", base: []string{"uv", "tool", "upgrade", quote(loc.Owner)}, flag: "--upgrade-package",
			args: []arg{{eco, loc.Name, ">=", p.Fixed}}}, nil, reason.Reason{}
	case "cargo-install":
		return &shell{template: "cargo-install", base: []string{"cargo", "install", "--locked"}, args: []arg{{eco, loc.Name, "@", p.Fixed}}}, nil, reason.Reason{}
	case "gem-installed":
		if loc.Tool == "" {
			return nil, nil, reason.New("gem_ruby_unknown", loc.Name, p.Fixed)
		}
		for _, q := range []string{loc.Tool, loc.Owner} {
			if err := checkPath(q); err != nil {
				return nil, nil, reason.From(err)
			}
		}
		// The gem program of that Ruby, into the folder it was found in:
		// a shell's GEM_HOME may point to another Ruby.
		return &shell{template: "gem-install", base: []string{quote(loc.Tool), "install", "--install-dir", quote(loc.Owner)},
			args: []arg{{eco, loc.Name, ":", p.Fixed}}}, nil, reason.Reason{}
	case "go-binary":
		if err := module.CheckImportPath(loc.Owner); err != nil {
			return nil, nil, reason.New("go_source_unknown")
		}
		return &shell{template: "go-install", base: []string{"go", "install"}, args: []arg{{eco, loc.Owner, "@v", strings.TrimPrefix(p.Fixed, "v")}}}, nil, reason.Reason{}
	}

	if loc.PathIssue != "" {
		return nil, nil, reason.New("path_issue", loc.PathIssue)
	}
	if err := checkPath(loc.Path); err != nil {
		return nil, nil, reason.From(err)
	}
	dir := filepath.Dir(loc.Path)
	dev := loc.Entry.Scope == depscope.Development
	e := loc.Entry

	ws, why := workspaces(e)
	if why.Text != "" {
		return nil, nil, why
	}

	sh := func(tpl string, base ...string) *shell { return &shell{template: tpl, dir: dir, base: base} }
	at := []arg{{eco, loc.Name, "@", p.Fixed}}
	bare := []arg{{eco, loc.Name, "", ""}}
	switch {
	case strings.HasPrefix(loc.Format, "npm"):
		if p.Kind == Regenerate {
			s := sh("npm-update-package", "npm", "update")
			s.args = bare
			return s, nil, reason.Reason{}
		}
		s := sh("npm-install", "npm", "install")
		if dev {
			s = sh("npm-install-dev", "npm", "install", "--save-dev")
		}
		if exact(e.Declared) {
			s.base = append(s.base, "--save-exact")
		}
		if npm6(loc.Format) {
			s.base = append(s.base, npm6Lock)
		}
		for _, w := range ws {
			s.base = append(s.base, "-w", quote(w))
		}
		s.args = at
		return s, nil, reason.Reason{}
	case strings.HasPrefix(loc.Format, "pnpm"):
		s := sh("pnpm-add", "pnpm", "add")
		if dev {
			s = sh("pnpm-add-dev", "pnpm", "add", "-D")
		}
		for _, w := range ws {
			s.base = append(s.base, "--filter", quote("./"+w))
		}
		s.args = at
		return s, nil, reason.Reason{}
	case loc.Format == "yarn v1":
		if p.Kind == Regenerate {
			// yarn upgrade does not move a transitive dependency.
			return nil, &contract.Command{Template: YarnResolutions, Text: fmt.Sprintf(`"resolutions": { "%s": "%s" }`, loc.Name, p.Fixed)}, reason.Reason{}
		}
		s := sh("yarn-add", "yarn", "add")
		if dev {
			s = sh("yarn-add-dev", "yarn", "add", "--dev")
		}
		s.args = ranged(at, e.Declared)
		return s, nil, reason.Reason{}
	case loc.Format == "bun":
		if p.Kind == Regenerate {
			// bun update makes a transitive dependency direct.
			return nil, &contract.Command{Template: BunOverrides, Text: fmt.Sprintf(`"overrides": { "%s": "%s" }`, loc.Name, p.Fixed)}, reason.Reason{}
		}
		if len(ws) > 0 {
			return nil, nil, reason.New("workspace_run", "bun", "bun add")
		}
		s := sh("bun-add", "bun", "add")
		if dev {
			s = sh("bun-add-dev", "bun", "add", "-d")
		}
		s.args = ranged(at, e.Declared)
		return s, nil, reason.Reason{}
	case loc.Format == "uv":
		pin := []arg{{eco, loc.Name, "==", p.Fixed}}
		if p.Kind == Regenerate {
			// Only uv.lock changes (checked with uv 0.13.15).
			s := sh("uv-lock-upgrade", "uv", "lock")
			s.flag, s.args = "--upgrade-package", pin
			return s, nil, reason.Reason{}
		}
		s := sh("uv-add", "uv", "add")
		if dev {
			s = sh("uv-add-dev", "uv", "add", "--dev")
		}
		s.args = pin
		return s, nil, reason.Reason{}
	case loc.Format == "poetry":
		if p.Kind == Regenerate {
			s := sh("poetry-update-package", "poetry", "update")
			s.args = bare
			return s, nil, reason.Reason{}
		}
		s := sh("poetry-add", "poetry", "add")
		if dev {
			s = sh("poetry-add-dev", "poetry", "add", "--group", "dev")
		}
		// poetry writes the version as given: an exact one would stop
		// the project's patches, so a declared ^ or ~ stays.
		s.args = ranged(at, e.Declared)
		return s, nil, reason.Reason{}
	case loc.Source == "mcp-server":
		// The agent's file is never edited: the fix is the spec to
		// write in the server's arguments, pinned to the fixed version.
		if loc.Ecosystem == "PyPI" {
			return nil, &contract.Command{Template: MCPPin, Text: loc.Name + "==" + p.Fixed}, reason.Reason{}
		}
		return nil, &contract.Command{Template: MCPPin, Text: loc.Name + "@" + p.Fixed}, reason.Reason{}
	case loc.Format == "requirements":
		// pip is not run on an environment the tool does not know:
		// the fix is the line to write in the file.
		return nil, &contract.Command{Template: RequirementsLine, Text: loc.Name + "==" + p.Fixed}, reason.Reason{}
	case loc.Ecosystem == "Go" && loc.Source == "go-mod":
		if loc.Name == "stdlib" || loc.Name == "toolchain" {
			return nil, nil, reason.New("go_stdlib")
		}
		s := sh("go-get", "go", "get")
		s.args = []arg{{eco, loc.Name, "@v", strings.TrimPrefix(p.Fixed, "v")}}
		s.suffix = " && go mod tidy"
		// Neither go get nor tidy touches vendor, which would then not
		// match go.mod: the build fails.
		switch loc.Format {
		case depscope.GoModVendor:
			s.suffix += " && go mod vendor"
		case depscope.GoModVendorOff:
			s.suffix += " && GOWORK=off go mod vendor"
		case depscope.GoWorkVendor:
			s.suffix += " && go work vendor"
		}
		return s, nil, reason.Reason{}
	case loc.Format == "cargo":
		if err := checkVersion(eco, loc.Version); err != nil {
			return nil, nil, reason.From(err)
		}
		// One crate per command: -p takes one package, and --precise one
		// version. name@version picks the copy when the lockfile has two.
		// The version is the argument, so that a site's findings on one
		// crate merge into a single command with the highest: after the
		// first of several, name@version is gone.
		s := sh("cargo-update-precise", "cargo", "update", "-p", quote(loc.Name+"@"+loc.Version), "--precise")
		s.args = []arg{{eco, "", "", p.Fixed}}
		return s, nil, reason.Reason{}
	case loc.Format == "bundler":
		if p.Kind != Regenerate {
			return nil, nil, reason.New("no_template")
		}
		level, err := gemLevel(loc.Version, p.Fixed)
		if err != nil {
			return nil, nil, reason.From(err)
		}
		// Only the lockfile changes (bundle lock installs nothing), and
		// --strict keeps the update within the level the fix needs.
		s := sh("bundle-lock-update", "bundle", "lock", "--conservative", level, "--strict", "--update")
		s.args = bare
		return s, nil, reason.Reason{}
	case loc.Format == "pdm", loc.Format == "Pipfile.lock":
		return nil, nil, reason.New("no_template_format", loc.Format)
	}
	return nil, nil, reason.New("no_template")
}

// gemLevel is the bundler update level that reaches fixed from cur: the
// first segment that changes.
func gemLevel(cur, fixed string) (string, error) {
	if checkVersion("RubyGems", cur) != nil {
		return "", reason.New("bad_gem_version")
	}
	c, f := strings.Split(cur, "."), strings.Split(fixed, ".")
	seg := func(s []string, i int) string {
		if i < len(s) {
			return s[i]
		}
		return "0"
	}
	switch {
	case seg(c, 0) != seg(f, 0):
		return "--major", nil
	case seg(c, 1) != seg(f, 1):
		return "--minor", nil
	}
	return "--patch", nil
}

// exact reports whether every spec the project declares is an exact
// version: npm then needs --save-exact to keep it so.
func exact(specs []string) bool {
	if len(specs) == 0 {
		return false
	}
	for _, s := range specs {
		if _, ok := parseSemver(strings.TrimPrefix(s, "=")); !ok || strings.HasPrefix(s, "v") {
			return false
		}
	}
	return true
}

// npm6Lock keeps the format of a lockfile npm 6 wrote, which npm 7 and
// later rewrite whole, and npm 6 cannot use after.
const npm6Lock = "--lockfile-version=1"

func npm6(format string) bool { return format == "npm v1" || format == "npm v0" }

var simpleRange = regexp.MustCompile(`^([~^])[0-9]+(\.[0-9]+){0,2}$`)

// ranged keeps the ^ or ~ the project declares: yarn and bun write
// what they are given, so an exact version would pin it. npm and pnpm keep
// it themselves. Any other range gets the exact version.
func ranged(at []arg, specs []string) []arg {
	op := ""
	for _, s := range specs {
		m := simpleRange.FindStringSubmatch(s)
		if m == nil || op != "" && m[1] != op {
			return at
		}
		op = m[1]
	}
	out := slices.Clone(at)
	for i := range out {
		out[i].sep += op
	}
	return out
}

// runtimeCommand installs the fixed release with the version manager the
// runtime came from, then removes the vulnerable one: every
// version on disk counts, so the finding resolves only when it is gone.
// uv is updated first when it is known how it was installed.
// The manager's own uninstall when it has one; Volta and golang.org/dl
// have none, and their version's folder is removed. Projects pinned to the
// old version are the user's step.
func runtimeCommand(loc Location, p Plan) (*shell, *contract.Command, reason.Reason) {
	eco := loc.Ecosystem
	if err := checkVersion(eco, p.Fixed); err != nil {
		return nil, nil, reason.From(err)
	}
	// Moving to another release line (Python 3.12 to 3.13, Node.js 22 to
	// 24) can break what runs on it: that is not a command to copy.
	if cur, fixed := releaseLine(eco, loc.Version), releaseLine(eco, p.Fixed); cur != fixed {
		return nil, nil, reason.New("other_line", cur, p.Fixed)
	}
	old := loc.Version
	if err := checkVersion(eco, old); err != nil {
		return nil, nil, reason.New("installed_version", err.Error())
	}
	v := []arg{{eco, "", "", p.Fixed}}
	at := func(name string) []arg { return []arg{{eco, name, "@", p.Fixed}} }
	then := func(parts ...string) string { return " && " + strings.Join(parts, " ") }
	sh := func(tpl string, base []string, args []arg, remove string) (*shell, *contract.Command, reason.Reason) {
		return &shell{template: tpl, base: base, args: args, suffix: remove}, nil, reason.Reason{}
	}
	rmdir := func(base string) (string, reason.Reason) {
		if err := checkPath(loc.Path); err != nil {
			return "", reason.From(err)
		}
		// Only the version's own folder, as the inventory found it.
		if filepath.Clean(loc.Path) != loc.Path || filepath.Base(loc.Path) != base {
			return "", reason.New("folder_moved", old)
		}
		return then("rm", "-rf", "--", quote(loc.Path)), reason.Reason{}
	}
	// Removing a Python breaks the virtual environments made with it, and
	// each is made again in its own way: the goal is said, not a command.
	if slices.ContainsFunc(loc.PinnedBy, func(p contract.Pin) bool { return p.Kind == contract.PinPythonEnv }) {
		return nil, nil, reason.New("python_envs", p.Fixed, old)
	}
	// The packages installed inside a runtime are deleted with it, and
	// none of these managers says so.
	if name := runtimeNames[eco]; name != "" && slices.ContainsFunc(loc.PinnedBy, func(p contract.Pin) bool { return p.Kind == contract.PinRuntimePackage }) {
		return nil, nil, reason.New("runtime_packages", name+" "+p.Fixed, old)
	}
	switch eco + " " + loc.Manager {
	case "Node volta":
		rm, why := rmdir(old)
		if why.Text != "" {
			return nil, nil, why
		}
		// Installing a release makes it Volta's default, and installing a
		// tool pins it to the default. With tools, projects or an old pnpm
		// package asking for the old release, or a default in
		// another line to put back, the fix is several steps that
		// depend on this Mac: the goal is said, not a command.
		if len(loc.PinnedBy) > 0 || voltaRestore(loc, p.install) {
			return nil, nil, reason.New("volta_steps", p.install, old)
		}
		// Already the default: installing it changes nothing, and reads
		// as if it did.
		if loc.Default == p.install {
			return &shell{template: "volta-install", base: []string{strings.TrimPrefix(rm, " && ")}}, nil, reason.Reason{}
		}
		return sh("volta-install", []string{"volta", "install"}, []arg{{eco, "node", "@", p.install}}, rm)
	case "Node nvm":
		return sh("nvm-install", []string{"nvm", "install"}, v, then("nvm", "uninstall", quote(old)))
	case "Node fnm":
		return sh("fnm-install", []string{"fnm", "install"}, v, then("fnm", "uninstall", quote(old)))
	case "Node mise":
		return sh("mise-install", []string{"mise", "install"}, at("node"), then("mise", "uninstall", quote("node@"+old)))
	case "Node asdf":
		return sh("asdf-install", []string{"asdf", "install", "nodejs"}, v, then("asdf", "uninstall", "nodejs", quote(old)))
	case "CPython pyenv":
		return sh("pyenv-install", []string{"pyenv", "install"}, v, then("pyenv", "uninstall", "-f", quote(old)))
	case "CPython uv":
		// uv downloads only the builds it knew of when it was built: an
		// older uv does not find a newer fixed release.
		base := []string{"uv", "python", "install"}
		switch loc.Tool {
		case "uv-installer":
			base = append([]string{"uv", "self", "update", "&&"}, base...)
		case "homebrew":
			base = append([]string{"brew", "upgrade", "uv", "&&"}, base...)
		}
		return sh("uv-python-install", base, v, then("uv", "python", "uninstall", quote(old)))
	case "CPython mise":
		return sh("mise-install", []string{"mise", "install"}, at("python"), then("mise", "uninstall", quote("python@"+old)))
	case "CPython asdf":
		return sh("asdf-install", []string{"asdf", "install", "python"}, v, then("asdf", "uninstall", "python", quote(old)))
	case "Go mise":
		return sh("mise-install", []string{"mise", "install"}, at("go"), then("mise", "uninstall", quote("go@"+old)))
	case "Go asdf":
		return sh("asdf-install", []string{"asdf", "install", "golang"}, v, then("asdf", "uninstall", "golang", quote(old)))
	case "Go golang.org/dl":
		rm, why := rmdir("go" + old)
		if why.Text != "" {
			return nil, nil, why
		}
		return &shell{template: "go-install-dl", base: []string{"go", "install"}, args: []arg{{eco, "golang.org/dl/go", "", p.Fixed}},
			// The installed program is only a wrapper: its download brings
			// the release, before the old one goes.
			suffix: "@latest" + then("go"+p.Fixed, "download") + rm}, nil, reason.Reason{}
	case "Go go-toolchain":
		return nil, nil, reason.New("go_toolchain", p.Fixed)
	case "Go go-installer":
		return nil, nil, reason.New("go_installer", p.Fixed)
	}
	return nil, nil, reason.New("unknown_manager", p.Fixed)
}

// newerFormula is the newest installed version of a formula that is later
// than the vulnerable one and has the fix, "" when there is none. A HEAD
// build has no version to compare.
func newerFormula(loc Location, fixed string) string {
	newest := ""
	for _, v := range loc.Installed {
		if strings.HasPrefix(v, "HEAD") {
			continue
		}
		over := func(o string, min int) bool {
			c, err := match.Compare("Homebrew", v, o)
			return err == nil && c >= min
		}
		if over(loc.Version, 1) && over(fixed, 0) && (newest == "" || over(newest, 1)) {
			newest = v
		}
	}
	return newest
}

var runtimeNames = map[string]string{"Node": "Node.js", "CPython": "Python", "Go": "Go"}

// releaseLine is the line of a runtime version: the major for Node.js,
// major.minor for CPython and Go.
func releaseLine(eco, v string) string {
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	if eco == "Node" || len(parts) < 2 {
		return parts[0]
	}
	minor := parts[1]
	if i := strings.IndexFunc(minor, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		minor = minor[:i] // 3.13rc1, go1.21rc2
	}
	return parts[0] + "." + minor
}

// editorPrograms are the editors' command-line programs (inventory.Editors).
var editorPrograms = []string{"code", "code-insiders", "cursor", "windsurf", "codium", "codium-insiders", "kiro", "positron", "antigravity-ide"}

// uninstallExtension is `<editor> --uninstall-extension 'publisher.name'`.
// One command per extension: the editors take one ID per flag, and other
// arguments would open as files, so commands of a site are chained, never
// merged.
func uninstallExtension(loc Location) Plan {
	p := Plan{Kind: Direct}
	if !slices.Contains(editorPrograms, loc.Tool) {
		return unavailable(Unknown, reason.New("unknown_editor"))
	}
	id := strings.TrimPrefix(loc.Name, "open-vsx.org/")
	if err := checkName("VSCode", id); err != nil {
		return unavailable(Unknown, reason.From(err))
	}
	p.sh = &shell{template: "editor-uninstall-extension", base: []string{loc.Tool, "--uninstall-extension", quote(id)}}
	p.Command = &contract.Command{Template: p.sh.template, Text: p.sh.text()}
	return p
}

// workspaces are the validated workspaces that declare a direct entry, or
// why its command cannot name them.
func workspaces(e depscope.Entry) ([]string, reason.Reason) {
	var ws []string
	root, outside := false, false
	for _, w := range e.Importers {
		root = root || w == ""
		outside = outside || w == ".." || strings.HasPrefix(w, "../")
	}
	if outside && !root {
		return nil, reason.New("outside_project")
	}
	for _, w := range e.Importers {
		if w == "" || w == ".." || strings.HasPrefix(w, "../") {
			continue
		}
		if err := checkWorkspace(w); err != nil {
			return nil, reason.From(err)
		}
		ws = append(ws, w)
	}
	return ws, reason.Reason{}
}

// uninstallPackage removes a malicious package: it has no fixed
// version, and the fix is that it is not there. Only a direct
// dependency, or a global package, has a command: a transitive one goes
// with whatever brings it in.
func uninstallPackage(loc Location) Plan {
	none := func(why reason.Reason) Plan { return unavailable(None, why) }
	eco := loc.Ecosystem
	if err := checkName(eco, loc.Name); err != nil {
		return none(reason.From(err))
	}
	bare := []arg{{eco, loc.Name, "", ""}}
	done := func(sh *shell) Plan {
		sh.args = bare
		return Plan{Kind: Direct, sh: sh, Command: &contract.Command{Template: sh.template, Text: sh.text()}}
	}
	if loc.Source == "npm-global" {
		switch loc.Manager {
		case "volta":
			return done(&shell{template: "volta-uninstall", base: []string{"volta", "uninstall"}})
		case "nvm":
			return none(reason.New("nvm_uninstall", loc.Name))
		}
		return done(&shell{template: "npm-uninstall-global", base: []string{"npm", "uninstall", "-g"}})
	}
	if loc.Format == "" {
		return none(reason.New("malicious_where"))
	}
	e := loc.Entry
	switch e.Relation {
	case depscope.Transitive:
		if len(e.Via) > 0 {
			via := e.Via
			if len(via) > 3 {
				via = via[:3]
			}
			return none(reason.New("malicious_via", strings.Join(via, ", "), loc.Name))
		}
		return none(reason.New("malicious_transitive"))
	case depscope.Direct:
	default:
		return none(reason.New("malicious_relation"))
	}
	if loc.PathIssue != "" {
		return none(reason.New("path_issue", loc.PathIssue))
	}
	if err := checkPath(loc.Path); err != nil {
		return none(reason.From(err))
	}
	ws, why := workspaces(e)
	if why.Text != "" {
		return none(why)
	}
	dir := filepath.Dir(loc.Path)
	dev := e.Scope == depscope.Development
	sh := func(tpl string, base ...string) *shell { return &shell{template: tpl, dir: dir, base: base} }
	switch {
	case strings.HasPrefix(loc.Format, "npm"):
		s := sh("npm-uninstall", "npm", "uninstall")
		if npm6(loc.Format) {
			s.base = append(s.base, npm6Lock)
		}
		for _, w := range ws {
			s.base = append(s.base, "-w", quote(w))
		}
		return done(s)
	case strings.HasPrefix(loc.Format, "pnpm"):
		s := sh("pnpm-remove", "pnpm", "remove")
		for _, w := range ws {
			s.base = append(s.base, "--filter", quote("./"+w))
		}
		return done(s)
	case loc.Format == "yarn v1":
		if len(ws) > 0 {
			return none(reason.New("workspace_run", "yarn", "yarn remove"))
		}
		return done(sh("yarn-remove", "yarn", "remove"))
	case loc.Format == "bun":
		if len(ws) > 0 {
			return none(reason.New("workspace_run", "bun", "bun remove"))
		}
		return done(sh("bun-remove", "bun", "remove"))
	case loc.Format == "uv":
		if dev {
			return done(sh("uv-remove-dev", "uv", "remove", "--dev"))
		}
		return done(sh("uv-remove", "uv", "remove"))
	case loc.Format == "poetry":
		if dev {
			return done(sh("poetry-remove-dev", "poetry", "remove", "--group", "dev"))
		}
		return done(sh("poetry-remove", "poetry", "remove"))
	}
	return none(reason.New("malicious_project"))
}

// UpgradeCask is `brew upgrade --cask 'T'` for an outdated cask.
func UpgradeCask(token string) Plan {
	if strings.Contains(token, "/") {
		return unavailable(Unknown, reason.New("bad_cask"))
	}
	return upgradeCask(token)
}

// UpgradeHeedGuard names our own cask with its tap: Homebrew then refreshes
// the taps when the last time was over 5 minutes ago. With the token alone it
// waits up to 24 hours, and says that the release just announced is not there
// (Homebrew 7.0.21, utils/auto-update.sh).
func UpgradeHeedGuard() Plan { return upgradeCask("heedguard/tap/heedguard") }

func upgradeCask(token string) Plan {
	if err := checkName("Homebrew", token); err != nil {
		return unavailable(Unknown, reason.New("bad_cask"))
	}
	p := Plan{Kind: Direct}
	p.sh = &shell{template: "brew-upgrade-cask", base: []string{"brew", "upgrade", "--cask"}, args: []arg{{"Homebrew", token, "", ""}}}
	p.Command = &contract.Command{Template: p.sh.template, Text: p.sh.text()}
	return p
}

// serverTemplates are the commands run on a server, as the user, by its
// package manager. They refresh the package lists first (a
// server's may be weeks old: 2026-12-12), then upgrade to the
// newest version its repositories offer, which includes the fix. dnf
// refreshes expired metadata by itself.
var serverTemplates = map[string]struct {
	template string
	base     []string
}{
	"dpkg": {"apt-upgrade", []string{"sudo", "apt-get", "update", "&&", "sudo", "apt-get", "install", "--only-upgrade"}},
	"rpm":  {"dnf-upgrade", []string{"sudo", "dnf", "upgrade"}},
	"apk":  {"apk-upgrade", []string{"sudo", "apk", "upgrade", "--update-cache"}},
}

// serverPkgRe is a dpkg, rpm or apk package name as the server inventory
// accepts it (internal/inventory).
var serverPkgRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,199}$`)

func serverCommand(loc Location, p Plan, t struct {
	template string
	base     []string
}) (*shell, *contract.Command, reason.Reason) {
	if _, ok := advisories.UbuntuRelease(loc.Ecosystem); ok && strings.Contains(p.Fixed, "+esm") {
		// Canonical publishes it only to Ubuntu Pro (ESM): apt does not
		// see it on a server that is not attached.
		return nil, nil, reason.New("ubuntu_pro", p.Fixed, loc.Name)
	}
	names := loc.Binaries
	if len(names) == 0 {
		names = []string{loc.Name}
	}
	sh := &shell{template: t.template, base: t.base}
	for _, n := range names {
		if !serverPkgRe.MatchString(n) {
			return nil, nil, reason.New("bad_package")
		}
		sh.args = append(sh.args, arg{loc.Ecosystem, n, "", ""})
	}
	return sh, nil, reason.Reason{}
}

// voltaRestore reports whether installing a Volta runtime's release would
// replace a default that must stay: a later one, or one in another line.
func voltaRestore(loc Location, install string) bool {
	def, eco := loc.Default, loc.Ecosystem
	if def == "" || def == loc.Version || def == install || checkVersion(eco, def) != nil {
		return false
	}
	c, err := match.Compare(eco, def, install)
	return err == nil && (c > 0 || releaseLine(eco, def) != releaseLine(eco, install))
}
