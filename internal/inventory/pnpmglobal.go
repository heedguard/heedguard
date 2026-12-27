package inventory

import (
	"path/filepath"
	"strings"
)

// PNPMGlobals counts the packages installed with pnpm add -g. They are not
// inventoried, so the scan says they are not checked. pnpm keeps them in
// projects of its own: global/5 up to pnpm 10, and one per installation in
// global/v11 since pnpm 11, with a link to each that is not counted twice.
func PNPMGlobals(env Env) int {
	if env.PNPMHome == "" {
		return 0
	}
	n := 0
	seen := map[string]bool{}
	for _, pat := range []string{"*", "*/*"} {
		ms, _ := filepath.Glob(filepath.Join(env.PNPMHome, "global", pat, "package.json"))
		for _, m := range ms {
			real, err := filepath.EvalSymlinks(m)
			if err != nil || seen[real] || filepath.Base(filepath.Dir(m)) == "node_modules" {
				continue
			}
			seen[real] = true
			var doc struct {
				Dependencies map[string]string `json:"dependencies"`
			}
			if readJSON(m, &doc) != nil {
				continue
			}
			for _, spec := range doc.Dependencies {
				// pnpm link: a working copy, whose lockfile the walk reads.
				if !strings.HasPrefix(spec, "link:") && !strings.HasPrefix(spec, "file:") {
					n++
				}
			}
		}
	}
	return n
}
