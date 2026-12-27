package scan

import (
	"path/filepath"

	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/walk"
)

// voltaPins tells each Node release Volta installed what asks for it
// again: the tools pinned to it and the projects whose package.json
// names it. It also keeps the default release and the installed ones, so
// that a fix does not lower the default.
func (in *Input) voltaPins(voltaHome string, cands map[string]walk.Candidate) {
	var manifests []string
	for p := range cands {
		if filepath.Base(p) == "package.json" {
			manifests = append(manifests, p)
		}
	}
	pins := inventory.VoltaPins(voltaHome, manifests)
	def, installed := inventory.VoltaNodes(voltaHome)
	for i := range in.Packages {
		p := &in.Packages[i]
		if p.Source == "runtime" && p.Manager == "volta" && p.Machine == "" {
			p.PinnedBy = pins[p.Version]
			p.Default, p.Installed = def, installed
		}
	}
}

// pythonPins tells each Python that a version manager installed which
// virtual environments run on it: removing it breaks them. found are the
// ones the walk saw.
func (in *Input) pythonPins(env inventory.Env, found []string) {
	var envs map[string][]string
	for i := range in.Packages {
		p := &in.Packages[i]
		if p.Source == "runtime" && p.Ecosystem == "CPython" && p.Machine == "" {
			if envs == nil {
				envs = inventory.PythonEnvs(env, found)
			}
			p.PinnedBy = append(p.PinnedBy, inventory.PinsOfPython(envs, p.Path)...)
		}
	}
}

// packagePins tells each runtime of the other version managers which
// packages are inside it: they are deleted with it.
func (in *Input) packagePins() {
	for i := range in.Packages {
		p := &in.Packages[i]
		if p.Source != "runtime" || p.Manager == "volta" || p.Machine != "" {
			continue
		}
		if rt := map[string]string{"Node": "node", "CPython": "python", "Go": "go"}[p.Ecosystem]; rt != "" {
			p.PinnedBy = append(p.PinnedBy, inventory.RuntimePackages(rt, p.Path)...)
		}
	}
}

// defaultPins tells each runtime of the other version managers that it is
// their default version.
func (in *Input) defaultPins(env inventory.Env) {
	defaults := inventory.RuntimeDefaults(env)
	runtimes := map[string]string{"Node": "node", "CPython": "python", "Go": "go"}
	for i := range in.Packages {
		p := &in.Packages[i]
		if p.Source == "runtime" && p.Manager != "volta" && p.Machine == "" {
			p.PinnedBy = inventory.PinsOfDefault(defaults, p.Manager, runtimes[p.Ecosystem], p.Version)
		}
	}
}
