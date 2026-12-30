package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

// The default release and the installed ones; what is not an exact version
// is left out.
func TestVoltaNodes(t *testing.T) {
	volta := t.TempDir()
	for _, d := range []string{"22.11.0", "24.1.0", "lts", "22.1.0;id"} {
		os.MkdirAll(filepath.Join(volta, "tools/image/node", d), 0o755)
	}
	os.MkdirAll(filepath.Join(volta, "tools/user"), 0o755)
	platform := filepath.Join(volta, "tools/user/platform.json")
	os.WriteFile(platform, []byte(`{"node":{"runtime":"24.1.0","npm":null}}`), 0o644)
	def, installed := VoltaNodes(volta)
	if def != "24.1.0" || len(installed) != 2 || installed[0] != "22.11.0" || installed[1] != "24.1.0" {
		t.Errorf("%q %q", def, installed)
	}
	os.WriteFile(platform, []byte(`{"node":{"runtime":"lts"}}`), 0o644)
	if def, _ := VoltaNodes(volta); def != "" {
		t.Errorf("default %q", def)
	}
	if def, installed := VoltaNodes(""); def != "" || installed != nil {
		t.Errorf("no Volta: %q %q", def, installed)
	}
}

// What asks Volta for each Node release: tools and projects, also through
// "extends"; anything that is not an exact version is left out.
func TestVoltaPins(t *testing.T) {
	dir := t.TempDir()
	volta := filepath.Join(dir, ".volta")
	write := func(rel, body string) string {
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
		return p
	}
	write(".volta/tools/user/packages/vercel.json", `{"name":"vercel","version":"58.5.1","platform":{"node":"22.22.2"}}`)
	write(".volta/tools/user/packages/@stripe/cli.json", `{"name":"@stripe/cli","version":"1.50.11","platform":{"node":"22.22.2"}}`)
	write(".volta/tools/user/packages/old.json", `{"name":"old","version":"1.0.0","platform":{"node":"20.1.0"}}`)
	write(".volta/tools/user/packages/bad.json", `{"name":"bad\nname","version":"1.0.0","platform":{"node":"22.22.2"}}`)
	write(".volta/tools/user/packages/range.json", `{"name":"r","version":"1.0.0","platform":{"node":"^22"}}`)
	a := write("a/package.json", `{"volta":{"node":"22.22.2"}}`)
	b := write("b/package.json", `{"volta":{"extends":"../a/package.json"}}`)
	c := write("c/package.json", `{"volta":{"node":"lts"}}`)
	d := write("d/package.json", `{"name":"no volta"}`)
	loop := write("e/package.json", `{"volta":{"extends":"package.json"}}`)

	pins, known := VoltaPins(volta, []string{a, b, c, d, loop})
	if known {
		t.Error("known, with a tool and projects whose version cannot be told")
	}
	var got []string
	for _, p := range pins["22.22.2"] {
		rel, _ := filepath.Rel(dir, p.Path)
		got = append(got, p.Kind+" "+p.Name+" "+p.Version+" "+rel)
	}
	want := []string{
		"volta-tool @stripe/cli 1.50.11 .volta/tools/user/packages/@stripe/cli.json",
		"volta-tool vercel 58.5.1 .volta/tools/user/packages/vercel.json",
		"volta-project   a",
		"volta-project   b",
	}
	if len(got) != len(want) {
		t.Fatalf("22.22.2: %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %q, want %q", i, got[i], want[i])
		}
	}
	if len(pins["20.1.0"]) != 1 || len(pins) != 2 {
		t.Errorf("pins: %+v", pins)
	}

	// With Volta's pnpm support, a pnpm tool is a leftover: installing it
	// again would change the default pnpm, but pnpx still runs it.
	write(".volta/tools/user/packages/pnpm.json", `{"name":"pnpm","version":"10.13.1","platform":{"node":"20.1.0"}}`)
	write(".volta/tools/user/packages/yarn.json", `{"name":"yarn","version":"1.22.0","platform":{"node":"20.1.0"}}`)
	if pins, _ := VoltaPins(volta, nil); len(pins["20.1.0"]) != 2 {
		t.Errorf("without a default pnpm: %d pins, want old and pnpm", len(pins["20.1.0"]))
	}
	write(".volta/tools/user/platform.json", `{"node":{"runtime":"22.22.2"},"pnpm":"10.32.1"}`)
	all, _ := VoltaPins(volta, nil)
	if p := all["20.1.0"]; len(p) != 2 || p[0].Name != "old" || p[1].Kind != PinVoltaLeftover || p[1].Name != "pnpm" {
		t.Errorf("with a default pnpm: %+v", p)
	}
	if pins, known := VoltaPins("", []string{a}); len(pins) != 0 || known {
		t.Error("without Volta, nothing")
	}
}

// What asks for each release is known only when every tool and project can
// be read: without that, none is said to be asked for by nothing.
func TestVoltaPinsKnown(t *testing.T) {
	for name, c := range map[string]struct {
		tool, project string
		want          bool
	}{
		"nothing odd":        {`{"name":"vercel","version":"58.5.1","platform":{"node":"22.22.2"}}`, `{"volta":{"node":"22.22.2"}}`, true},
		"no volta key":       {`{"name":"vercel","version":"58.5.1","platform":{"node":"22.22.2"}}`, `{"name":"x"}`, true},
		"only npm pinned":    {`{"name":"vercel","version":"58.5.1","platform":{"node":"22.22.2"}}`, `{"volta":{"npm":"11.0.0"}}`, true},
		"a tool half read":   {`{"name":"ver`, `{}`, false},
		"a tool with a tag":  {`{"name":"vercel","version":"58.5.1","platform":{"node":"lts"}}`, `{}`, false},
		"a broken project":   {`{"name":"vercel","version":"58.5.1","platform":{"node":"22.22.2"}}`, `{"volta":{"node":`, false},
		"a project with tag": {`{"name":"vercel","version":"58.5.1","platform":{"node":"22.22.2"}}`, `{"volta":{"node":"lts"}}`, false},
		"extends nowhere":    {`{"name":"vercel","version":"58.5.1","platform":{"node":"22.22.2"}}`, `{"volta":{"extends":"../gone.json"}}`, false},
	} {
		dir := t.TempDir()
		tools, project := filepath.Join(dir, "tools/user/packages"), filepath.Join(dir, "package.json")
		os.MkdirAll(tools, 0o755)
		os.WriteFile(filepath.Join(tools, "t.json"), []byte(c.tool), 0o644)
		os.WriteFile(project, []byte(c.project), 0o644)
		if _, known := VoltaPins(dir, []string{project, filepath.Join(dir, "deleted/package.json")}); known != c.want {
			t.Errorf("%s: known %v", name, known)
		}
	}
}
