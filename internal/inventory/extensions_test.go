package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Extensions count when extensions.json lists them, their folder exists
// and .obsolete does not name it; without the list, each package.json.
// Hostile entries are refused.
func TestEditorExtensions(t *testing.T) {
	home := t.TempDir()
	write := func(p, s string) {
		t.Helper()
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	vs := filepath.Join(home, ".vscode", "extensions")
	for _, d := range []string{"a.ok-1.0.0", "b.gone-2.0.0", "c.old-1.0.0", "e.badver-1.0.0", "f.bad-1.0.0"} {
		os.MkdirAll(filepath.Join(vs, d), 0o755)
	}
	write(filepath.Join(vs, "extensions.json"), `[
	 {"identifier":{"id":"A.ok"},"version":"1.0.0","relativeLocation":"a.ok-1.0.0"},
	 {"identifier":{"id":"b.gone"},"version":"2.0.0","relativeLocation":"b.gone-2.0.0"},
	 {"identifier":{"id":"c.old"},"version":"1.0.0","relativeLocation":"c.old-1.0.0"},
	 {"identifier":{"id":"d.missing"},"version":"1.0.0","relativeLocation":"d.missing-1.0.0"},
	 {"identifier":{"id":"e.badver"},"version":"1.0.0; rm -rf ~","relativeLocation":"e.badver-1.0.0"},
	 {"identifier":{"id":"f.bad'name"},"version":"1.0.0","relativeLocation":"f.bad-1.0.0"},
	 {"identifier":{"id":"g.escape"},"version":"1.0.0","relativeLocation":"../../etc"},
	 {"identifier":{"id":"h.dot"},"version":"1.0.0","relativeLocation":".."}
	]`)
	write(filepath.Join(vs, ".obsolete"), `{"c.old-1.0.0": true}`)
	os.RemoveAll(filepath.Join(vs, "b.gone-2.0.0"))
	cu := filepath.Join(home, ".cursor", "extensions")
	write(filepath.Join(cu, "p.one-0.1.0", "package.json"), `{"publisher":"p","name":"one","version":"0.1.0"}`)
	write(filepath.Join(cu, "q.big-1.0.0", "package.json"), `{"publisher":"q","name":"big","version":"`+strings.Repeat("9", 5<<20)+`"}`)
	write(filepath.Join(home, ".windsurf", "extensions", "extensions.json"), `{"not":"a list"}`)

	r := Collect(Env{Home: home}, []Collector{EditorExtensions{}})
	var got []string
	for _, p := range r.Packages {
		got = append(got, strings.Join([]string{p.Manager, p.Name, p.Version, filepath.Base(p.Location), p.Tool, p.Kind}, " "))
	}
	want := []string{"VS Code A.ok 1.0.0 a.ok-1.0.0 code ", "Cursor p.one 0.1.0 p.one-0.1.0 cursor open-vsx"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(r.Rejected) != 4 { // bad version, bad ID, big package.json, Windsurf's list
		t.Errorf("rejected: %+v", r.Rejected)
	}
	for _, x := range r.Rejected {
		if strings.Contains(x.Reason, "rm -rf") {
			t.Errorf("a hostile value in the reason: %q", x.Reason)
		}
	}
	// Checked: the Marketplace's editors also against its removals;
	// Open VSX's under its registry's name.
	var checked []string
	for _, p := range r.Packages {
		for _, c := range p.Checked() {
			checked = append(checked, c.Ecosystem+" "+c.Name)
		}
	}
	if s := strings.Join(checked, ","); s != "VSCode A.ok,VSMarketplace A.ok,VSCode open-vsx.org/p.one" {
		t.Errorf("checked: %s", s)
	}
}

// Every editor's extensions are read, and those of one not known are
// counted, never taken for checked.
func TestEditorsKnownAndNot(t *testing.T) {
	home := t.TempDir()
	put := func(dir, list string) {
		t.Helper()
		os.MkdirAll(filepath.Join(home, dir, "a.b-1.0.0"), 0o755)
		if err := os.WriteFile(filepath.Join(home, dir, "extensions.json"), []byte(list), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	list := `[{"identifier":{"id":"a.b"},"version":"1.0.0","relativeLocation":"a.b-1.0.0"}]`
	for _, ed := range Editors {
		put(ed.Dir, list)
	}
	put(".trae/extensions", list)
	put(".other/extensions", `{"not":"a list"}`)
	put(".empty/extensions", `[]`)
	put(".bad name/extensions", list)
	env := Env{Home: home}
	r := Collect(env, []Collector{EditorExtensions{}})
	got := map[string]bool{}
	for _, p := range r.Packages {
		got[p.Manager] = p.Kind == "open-vsx"
	}
	if len(got) != len(Editors) {
		t.Errorf("read %v", got)
	}
	for _, name := range []string{"Kiro", "Antigravity", "Antigravity IDE", "Positron", "VSCodium Insiders"} {
		if !got[name] {
			t.Errorf("%s: not read, or not as Open VSX's", name)
		}
	}
	if u := UnknownEditors(env); len(u) != 1 || u[0] != (UnknownEditor{Folder: ".trae", Extensions: 1}) {
		t.Errorf("unknown: %+v", u)
	}
}
