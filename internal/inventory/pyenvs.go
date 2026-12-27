package inventory

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/safeio"
)

// PythonEnvs finds which Python each virtual environment runs on, by the
// environment's folder: those of uv tool, pipx, Poetry, pipenv,
// virtualenvwrapper and pyenv-virtualenv, and found, the ones the walk saw.
//
// The folders are kept as the environment writes them, links unresolved:
// uv names most by minor version, a link it moves to the newest
// release, and those environments outlive the old one.
func PythonEnvs(env Env, found []string) map[string][]string {
	dirs := append([]string{}, found...)
	glob := func(parts ...string) {
		m, _ := filepath.Glob(filepath.Join(append(parts, "pyvenv.cfg")...))
		for _, p := range m {
			dirs = append(dirs, filepath.Dir(p))
		}
	}
	for _, h := range env.PipxHomes {
		if h != "" {
			glob(h, "venvs/*")
			glob(h, "shared")
		}
	}
	if env.UVToolDir != "" {
		glob(env.UVToolDir, "*")
	}
	if h := env.Home; h != "" {
		glob(h, "Library/Caches/pypoetry/virtualenvs/*")
		glob(h, ".cache/pypoetry/virtualenvs/*")
		glob(h, ".local/share/virtualenvs/*")
		glob(h, ".virtualenvs/*")
		glob(h, ".pyenv/versions/*/envs/*")
	}
	out := map[string][]string{}
	for _, d := range dirs {
		if _, ok := out[d]; ok {
			continue
		}
		if uses := envPythons(d); len(uses) > 0 {
			out[d] = uses
		}
	}
	return out
}

// envPythons are the folders of the Python an environment names: "home" in
// pyvenv.cfg and the targets of its python links.
func envPythons(dir string) []string {
	var out []string
	add := func(p string) {
		if filepath.IsAbs(p) && plain(p, 4096) {
			out = append(out, filepath.Clean(p))
		}
	}
	b, err := safeio.ReadFile(filepath.Join(dir, "pyvenv.cfg"), 64<<10)
	if err != nil {
		return nil
	}
	for line := range strings.Lines(string(b)) {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "home" {
			add(strings.TrimSpace(v))
		}
	}
	for _, name := range []string{"python", "python3"} {
		p := filepath.Join(dir, "bin", name)
		if info, err := os.Lstat(p); err != nil || info.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		if to, err := os.Readlink(p); err == nil {
			add(to)
		}
	}
	return out
}

// PinsOfPython are the environments that run on the Python installed in
// root.
func PinsOfPython(envs map[string][]string, root string) []contract.Pin {
	var pins []contract.Pin
	for dir, uses := range envs {
		for _, u := range uses {
			if u == root || strings.HasPrefix(u, root+string(filepath.Separator)) {
				pins = append(pins, contract.Pin{Kind: contract.PinPythonEnv, Path: dir})
				break
			}
		}
	}
	sort.Slice(pins, func(i, j int) bool { return pins[i].Path < pins[j].Path })
	return pins
}
