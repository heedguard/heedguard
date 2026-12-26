package depscope

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/mod/modfile"
)

// Formats of a go.mod: what its vendor folder needs after a change.
const (
	GoMod          = "go.mod"
	GoModVendor    = "go.mod vendor"          // its own vendor folder
	GoModVendorOff = "go.mod vendor, go.work" // its own, inside a workspace that does not use it
	GoWorkVendor   = "go.mod, go.work vendor" // the workspace's
)

// goFormat looks for the vendor folder the go command would leave behind:
// the workspace's, next to the nearest go.work, or the module's.
func goFormat(gomod string) string {
	dir := filepath.Dir(gomod)
	work := ""
	for d := dir; ; d = filepath.Dir(d) {
		if fi, err := os.Stat(filepath.Join(d, "go.work")); err == nil && fi.Mode().IsRegular() {
			work = d
			break
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	if work != "" {
		if found, ws := vendored(work); found && ws {
			return GoWorkVendor
		}
	}
	if found, ws := vendored(dir); !found || ws {
		return GoMod
	}
	if work != "" {
		return GoModVendorOff
	}
	return GoModVendor
}

// vendored reports whether the folder has a vendor/modules.txt, and whether
// go work vendor wrote it.
func vendored(dir string) (found, workspace bool) {
	p := filepath.Join(dir, "vendor", "modules.txt")
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		return false, false
	}
	f, err := os.Open(p)
	if err != nil {
		return false, false
	}
	defer f.Close()
	line, _ := bufio.NewReaderSize(f, 64).ReadSlice('\n')
	return true, strings.TrimSpace(string(line)) == "## workspace"
}

// goMod reads go.mod. Go has no development dependencies: everything is
// production, and "// indirect" marks the transitive ones. go.mod has no
// graph, so a transitive module does not say which direct one needs it, and
// ranges do not apply (Go picks the minimum version that satisfies all).
func goMod(path string, read func() ([]byte, error), l *Lockfile) error {
	b, err := read()
	if err != nil {
		return err
	}
	f, err := modfile.ParseLax("go.mod", b, nil)
	if err != nil {
		return err
	}
	l.Format = goFormat(path)
	l.entries = map[string]*Entry{}
	for _, r := range f.Require {
		e := Entry{Name: r.Mod.Path, Version: strings.TrimPrefix(r.Mod.Version, "v"), Scope: Production, Relation: Direct}
		if r.Indirect {
			e.Relation = Transitive
		}
		merge(l.entries, key("Go", e.Name, e.Version), e)
	}
	return nil
}
