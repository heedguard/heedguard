package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/walk"
)

// GlobalTimes says when what the collectors read outside repos last changed:
// receipts, manifests, and the folders whose names say what is installed.
// Comparing two of them (GlobalsChanged) is much cheaper than running the
// collectors. Nothing is opened but folders.
func GlobalTimes(env Env) map[string]int64 {
	out := map[string]int64{}
	add := func(dir string, patterns ...string) {
		if dir == "" {
			return
		}
		for _, p := range patterns {
			if p = filepath.Join(dir, p); filepath.IsAbs(p) {
				times(p, out)
			}
		}
	}
	npm := func(dir string) { add(dir, "*/package.json", "@*/*/package.json") }

	for _, p := range env.BrewPrefixes {
		add(p, "Cellar/*/*/INSTALL_RECEIPT.json", "Caskroom/*/*", "Caskroom/*/.metadata/INSTALL_RECEIPT.json",
			"lib/ruby/gems/*/specifications")
		npm(filepath.Join(p, "lib/node_modules"))
	}
	for _, d := range env.AppDirs {
		add(d, "*.app/Contents/Info.plist", "*.app/Wrapper/*.app/Info.plist", "*/*.app/Contents/Info.plist")
	}
	for _, d := range env.SitePackages {
		add(d, "")
	}
	for _, d := range env.GoBinDirs {
		add(d, "*")
	}
	for _, d := range env.PipxHomes {
		add(d, "venvs/*/pipx_metadata.json", "venvs/*/lib/python3*/site-packages")
	}
	add(env.UVToolDir, "*/uv-receipt.toml", "*/lib/python3*/site-packages")
	for _, d := range env.SystemGemDirs {
		add(d, "specifications")
	}
	for _, r := range env.RubyRoots {
		add(r.Glob, "lib/ruby/gems/*/specifications")
	}
	add(env.VoltaHome, "tools/user/platform.json", "tools/user/packages/*.json", "tools/user/packages/@*/*.json")
	add(env.NVMDir, "alias/default")
	add(env.CargoHome, ".crates2.json")
	add(env.PNPMHome, "global/*/package.json", "global/*/*/package.json")
	add(env.GoInstallDir, "VERSION")
	for _, s := range runtimeSources(env) {
		entries, _ := os.ReadDir(s.dir)
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || s.parse(e.Name()) == "" {
				continue
			}
			// What is inside changes with use; that it is there does not.
			root := filepath.Join(s.dir, e.Name())
			out[root] = 1
			switch s.runtime {
			case "node":
				npm(filepath.Join(root, "lib/node_modules"))
				npm(filepath.Join(root, "installation/lib/node_modules"))
			case "python":
				add(root, "lib/python3*/site-packages")
			case "go":
				add(root, "bin/*", "packages/bin/*")
			}
		}
	}
	if env.Home != "" {
		add(env.Home, ".gem/ruby/*/specifications")
		for _, ed := range Editors {
			add(filepath.Join(env.Home, ed.Dir), "extensions.json", ".obsolete", "*/package.json")
		}
		if p := npmrcPrefix(env.Home); p != "" {
			npm(filepath.Join(p, "lib/node_modules"))
		}
	}
	return out
}

// times adds to out the change time of every path that matches the pattern.
// Below a wildcard, one that does not exist counts too, as 0: it says that
// the folder above is there. Hidden names match only a pattern's own.
func times(pattern string, out map[string]int64) {
	expand("/", strings.Split(strings.Trim(pattern, "/"), "/"), out)
}

func expand(dir string, parts []string, out map[string]int64) {
	for i, part := range parts {
		if !strings.ContainsAny(part, "*?[") {
			dir = filepath.Join(dir, part)
			continue
		}
		rest := parts[i+1:]
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") || len(rest) > 0 && e.Type().IsRegular() {
				continue
			}
			if ok, _ := filepath.Match(part, e.Name()); ok {
				expand(filepath.Join(dir, e.Name()), rest, out)
			}
		}
		return
	}
	// Links are followed, as the collectors do.
	out[dir] = walk.ChangeTime(dir)
}

// GlobalsChanged are the folders of GlobalDirs with something new, changed or
// gone between two GlobalTimes.
func GlobalsChanged(env Env, was, now map[string]int64) []string {
	dirs := GlobalDirs(env)
	var out []string
	add := func(p string) {
		for _, d := range dirs {
			if walk.Within(p, []string{d}) && !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
	}
	for p, t := range now {
		if old, ok := was[p]; !ok || old != t {
			add(p)
		}
	}
	for p := range was {
		if _, ok := now[p]; !ok {
			add(p)
		}
	}
	slices.Sort(out)
	return out
}
