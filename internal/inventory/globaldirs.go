package inventory

import (
	"path/filepath"
	"slices"
	"strings"
)

// GlobalDirs are the folders, and a file, under which the collectors of what
// is installed outside repos look, whether they exist or not. A change in one
// is a reason to run them again.
func GlobalDirs(env Env) []string {
	var out []string
	add := func(patterns ...string) {
		for _, p := range patterns {
			if p = beforeGlob(p); filepath.IsAbs(p) && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	under := func(dir string, rel ...string) {
		if dir != "" {
			for _, r := range rel {
				add(filepath.Join(dir, r))
			}
		}
	}
	for _, p := range env.BrewPrefixes {
		under(p, "Cellar", "Caskroom", "lib/node_modules", "lib/ruby/gems")
	}
	add(env.AppDirs...)
	add(env.SitePackages...)
	add(env.GoBinDirs...)
	add(env.PipxHomes...)
	add(env.SystemGemDirs...)
	for _, r := range env.RubyRoots {
		add(r.Glob)
	}
	under(env.VoltaHome, "tools")
	under(env.NVMDir, "versions", "alias")
	under(env.CargoHome, ".crates2.json")
	under(env.PNPMHome, "global")
	add(env.UVToolDir, env.GoInstallDir)
	for _, s := range runtimeSources(env) {
		add(s.dir)
	}
	if env.Home != "" {
		under(env.Home, ".gem/ruby")
		for _, ed := range Editors {
			under(env.Home, ed.Dir)
		}
		if p := npmrcPrefix(env.Home); p != "" {
			under(p, "lib/node_modules")
		}
	}
	slices.Sort(out)
	return out
}

// beforeGlob is the folder of a glob pattern above its first wildcard.
func beforeGlob(p string) string {
	i := strings.IndexAny(p, "*?[")
	if i < 0 {
		return p
	}
	return filepath.Dir(p[:i] + "x")
}

// ReadsLockfile reports whether the packages of a file with this name are
// read (Lockfiles), rather than only what its project declares.
func ReadsLockfile(name string) bool {
	_, ok := lockfileKindOf(name)
	return ok
}
