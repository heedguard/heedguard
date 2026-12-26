package inventory

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/heedguard/heedguard/internal/contract"
)

// defaultVerRe is a version, or the start of one: "22", "3.12".
var defaultVerRe = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){0,2}$`)

// runtimeOf is the runtime that a manager's tool name stands for.
var runtimeOf = map[string]string{"node": "node", "nodejs": "node", "python": "python", "go": "go", "golang": "go"}

// RuntimeDefaults finds the default versions of nvm, fnm, mise, asdf and
// pyenv, by "manager runtime". Only what names a version counts: an alias
// such as lts/* moves by itself. The files are the user's, but every value
// is checked: a version or nothing.
func RuntimeDefaults(env Env) map[string][]contract.Pin {
	out := map[string][]contract.Pin{}
	add := func(manager, runtime, ver, path string) {
		ver = strings.TrimPrefix(strings.TrimSpace(ver), "v")
		if runtime == "" || !defaultVerRe.MatchString(ver) || CheckPath(path) != "" {
			return
		}
		k := manager + " " + runtime
		out[k] = append(out[k], contract.Pin{Kind: contract.PinRuntimeDefault, Name: manager, Version: ver, Path: path})
	}
	if env.NVMDir != "" {
		p := filepath.Join(env.NVMDir, "alias/default")
		add("nvm", "node", readSmall(p), p)
	}
	h := env.Home
	if h == "" {
		return out
	}
	// A link to …/node-versions/v22.22.2/installation.
	fnm := filepath.Join(h, ".local/share/fnm/aliases/default")
	if to, err := os.Readlink(fnm); err == nil {
		add("fnm", "node", filepath.Base(filepath.Dir(to)), fnm)
	}
	pyenv := filepath.Join(h, ".pyenv/version")
	for _, v := range strings.Fields(readSmall(pyenv)) {
		add("pyenv", "python", v, pyenv)
	}
	// asdf's file, which mise reads too.
	tools := filepath.Join(h, ".tool-versions")
	for line := range strings.Lines(readSmall(tools)) {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		for i := 1; i < len(f); i++ {
			add("asdf", runtimeOf[f[0]], f[i], tools)
			add("mise", runtimeOf[f[0]], f[i], tools)
		}
	}
	mise := filepath.Join(h, ".config/mise/config.toml")
	var conf struct {
		Tools map[string]any `toml:"tools"`
	}
	if _, err := toml.Decode(readSmall(mise), &conf); err == nil {
		for name, v := range conf.Tools {
			for _, ver := range miseVersions(v) {
				add("mise", runtimeOf[name], ver, mise)
			}
		}
	}
	return out
}

// miseVersions reads "22", ["22", "20"] and { version = "22" }.
func miseVersions(v any) []string {
	switch v := v.(type) {
	case string:
		return []string{v}
	case map[string]any:
		return miseVersions(v["version"])
	case []any:
		var out []string
		for _, x := range v {
			switch x.(type) {
			case string, map[string]any:
				out = append(out, miseVersions(x)...)
			}
		}
		return out
	case []map[string]any:
		var out []string
		for _, x := range v {
			out = append(out, miseVersions(x)...)
		}
		return out
	}
	return nil
}

// PinsOfDefault are the defaults of a manager that name a version.
func PinsOfDefault(defaults map[string][]contract.Pin, manager, runtime, version string) []contract.Pin {
	return slices.DeleteFunc(slices.Clone(defaults[manager+" "+runtime]), func(p contract.Pin) bool { return !p.AsksFor(version) })
}

// readSmall reads a short regular file; "" when it is not one.
func readSmall(path string) string {
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return ""
	}
	return string(b)
}
