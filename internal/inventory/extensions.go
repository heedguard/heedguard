package inventory

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Editor is an editor of the VS Code family: where its extensions live
// and the program that uninstalls them.
type Editor struct {
	Name, Program, Dir string // Dir is relative to the home folder
	// OpenVSX is true for editors that install from Open VSX instead of
	// Microsoft's Marketplace.
	OpenVSX bool
}

// Editors are the editors whose extensions are read. Their extensions are
// checked against OSV's VSCode ecosystem, the records of their own
// registry: Microsoft's Marketplace, with its list of removed extensions,
// or Open VSX.
var Editors = []Editor{
	{"VS Code", "code", ".vscode/extensions", false},
	{"VS Code Insiders", "code-insiders", ".vscode-insiders/extensions", false},
	{"Cursor", "cursor", ".cursor/extensions", true},
	{"Windsurf", "windsurf", ".windsurf/extensions", true},
	{"VSCodium", "codium", ".vscode-oss/extensions", true},
}

// EditorExtensions reads the extensions of each editor from its
// extensions.json: an entry counts when its folder exists and is not in
// .obsolete, which is what `code --list-extensions` lists (measured on
// VS Code and Cursor). Without extensions.json, each folder's
// package.json.
type EditorExtensions struct{}

func (EditorExtensions) Name() string { return "editor-extension" }

// extIDRe is publisher.name, as the Marketplace allows them.
var (
	extIDRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}\.[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	extVerRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]{1,64})?$`)
)

func (e EditorExtensions) Collect(env Env, r *Result) {
	if env.Home == "" {
		return
	}
	for _, ed := range Editors {
		dir := filepath.Join(env.Home, ed.Dir)
		if !isDir(dir) {
			continue
		}
		r.Roots = append(r.Roots, Root{Source: e.Name(), Path: dir, Note: ed.Name})
		obsolete := map[string]bool{}
		if err := readJSON(filepath.Join(dir, ".obsolete"), &obsolete); err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.reject(e.Name(), filepath.Join(dir, ".obsolete"), "not a JSON object of folders")
		}
		var list []struct {
			Identifier struct {
				ID string `json:"id"`
			} `json:"identifier"`
			Version          string `json:"version"`
			RelativeLocation string `json:"relativeLocation"`
		}
		err := readJSON(filepath.Join(dir, "extensions.json"), &list)
		if errors.Is(err, fs.ErrNotExist) {
			e.fromFolders(dir, ed, obsolete, r)
			continue
		}
		if err != nil {
			r.reject(e.Name(), filepath.Join(dir, "extensions.json"), "not a readable list of extensions")
			continue
		}
		for _, x := range list {
			rel := x.RelativeLocation
			if rel == "" || rel != filepath.Base(rel) || rel == "." || rel == ".." || strings.HasPrefix(rel, ".") || obsolete[rel] {
				continue
			}
			if !isDir(filepath.Join(dir, rel)) {
				continue // uninstalled; the list keeps it until the editor rewrites it
			}
			e.add(r, ed, dir, rel, x.Identifier.ID, x.Version)
		}
	}
}

// fromFolders reads each extension folder's package.json.
func (e EditorExtensions) fromFolders(dir string, ed Editor, obsolete map[string]bool, r *Result) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		r.errorf(err)
		return
	}
	for _, de := range entries {
		rel := de.Name()
		if !de.IsDir() || strings.HasPrefix(rel, ".") || obsolete[rel] {
			continue
		}
		var m struct{ Publisher, Name, Version string }
		if err := readJSON(filepath.Join(dir, rel, "package.json"), &m); err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				r.reject(e.Name(), filepath.Join(dir, rel, "package.json"), "not a readable package.json")
			}
			continue
		}
		e.add(r, ed, dir, rel, m.Publisher+"."+m.Name, m.Version)
	}
}

func (e EditorExtensions) add(r *Result, ed Editor, dir, rel, id, version string) {
	loc := filepath.Join(dir, rel)
	if !extIDRe.MatchString(id) {
		r.reject(e.Name(), loc, "bad extension ID")
		return
	}
	if !extVerRe.MatchString(version) {
		r.reject(e.Name(), loc, fmt.Sprintf("bad version of %s", id))
		return
	}
	p := Package{Ecosystem: "VSCode", Name: id, Version: version, Source: e.Name(),
		Location: loc, Direct: boolp(true), Manager: ed.Name, Tool: ed.Program}
	if ed.OpenVSX {
		p.Kind = "open-vsx"
	}
	r.Packages = append(r.Packages, p)
}
