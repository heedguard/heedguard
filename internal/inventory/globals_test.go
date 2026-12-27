package inventory

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func gemspec(name, version string) string {
	return "# -*- encoding: utf-8 -*-\n# stub: " + name + " " + version + " ruby lib\n\nGem::Specification.new do |s|\n  s.name = \"" + name + "\".freeze\n  s.version = \"" + version + "\".freeze\n  s.require_paths = [\"lib\".freeze]\nend\n"
}

func distInfo(name, version string) string {
	return "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n"
}

func TestPipx(t *testing.T) {
	home := tree(t, map[string]string{
		".local/pipx/venvs/httpie/pipx_metadata.json":                                              `{"main_package": {"package": "httpie", "package_version": "2.6.0"}, "pipx_metadata_version": "0.5"}`,
		".local/pipx/venvs/httpie/lib/python3.12/site-packages/httpie-2.6.0.dist-info/METADATA":    distInfo("httpie", "2.6.0"),
		".local/pipx/venvs/httpie/lib/python3.12/site-packages/requests-2.25.0.dist-info/METADATA": distInfo("requests", "2.25.0"),
		".local/pipx/venvs/no-meta/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA":     distInfo("six", "1.16.0"),
		".local/pipx/venvs/bad;name/pipx_metadata.json":                                            `{"main_package": {"package": "x"}}`,
	})
	r := Collect(Env{Home: home, PipxHomes: []string{filepath.Join(home, ".local/pipx"), filepath.Join(home, "missing")}}, []Collector{Pipx{}})
	equal(t, summary(r), []string{"httpie@2.6.0", "requests@2.25.0"})
	for _, p := range r.Packages {
		if p.Source != "pipx" || p.Owner != "httpie" || p.Direct == nil || *p.Direct != (p.Name == "httpie") {
			t.Errorf("%+v", p)
		}
	}
	if len(r.Rejected) != 2 {
		t.Errorf("rejected: %+v", r.Rejected)
	}
}

func TestUVTools(t *testing.T) {
	const tools = ".local/share/uv/tools/"
	home := tree(t, map[string]string{
		tools + "my-tool/uv-receipt.toml":                                                 `[tool]`,
		tools + "my-tool/lib/python3.12/site-packages/My_Tool-2.6.0.dist-info/METADATA":   distInfo("My_Tool", "2.6.0"),
		tools + "my-tool/lib/python3.12/site-packages/requests-2.25.0.dist-info/METADATA": distInfo("requests", "2.25.0"),
		tools + "bad;name/uv-receipt.toml":                                                `[tool]`,
		tools + "leftover/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA":     distInfo("six", "1.16.0"),
		tools + ".lock": "",
	})
	r := Collect(Env{Home: home, UVToolDir: filepath.Join(home, tools)}, []Collector{UVTools{}})
	equal(t, summary(r), []string{"My_Tool@2.6.0", "requests@2.25.0"})
	for _, p := range r.Packages {
		if p.Source != "uv-tool" || p.Owner != "my-tool" || p.Direct == nil || *p.Direct != (p.Name == "My_Tool") {
			t.Errorf("%+v", p)
		}
	}
	if len(r.Rejected) != 1 {
		t.Errorf("rejected: %+v", r.Rejected)
	}
	if r := Collect(Env{Home: home}, []Collector{UVTools{}}); len(r.Packages) != 0 {
		t.Errorf("no folder: %+v", r.Packages)
	}
}

// As pnpm 10 and pnpm 12 leave them.
func TestPNPMGlobals(t *testing.T) {
	home := tree(t, map[string]string{
		"pnpm/global/5/package.json":                         `{"dependencies": {"is-odd": "3.0.0", "cli": "link:../cli", "own": "file:../own"}}`,
		"pnpm/global/5/node_modules/is-odd/package.json":     `{"dependencies": {"is-number": "6.0.0"}}`,
		"pnpm/global/5/node_modules/package.json":            `{"dependencies": {"x": "1.0.0"}}`,
		"pnpm/global/v11/55ff-0/package.json":                `{"dependencies": {"a": "1.0.0", "b": "^2.0.0"}}`,
		"pnpm/global/v11/bad/package.json":                   `{`,
		"pnpm/global/v11/55ff-0/node_modules/a/package.json": `{"dependencies": {"c": "1.0.0"}}`,
	})
	if err := os.Symlink("55ff-0", filepath.Join(home, "pnpm/global/v11/638e")); err != nil {
		t.Fatal(err)
	}
	if n := PNPMGlobals(Env{PNPMHome: filepath.Join(home, "pnpm")}); n != 3 {
		t.Errorf("%d packages, want 3", n)
	}
	for _, e := range []Env{{}, {PNPMHome: filepath.Join(home, "missing")}} {
		if n := PNPMGlobals(e); n != 0 {
			t.Errorf("%+v: %d packages", e, n)
		}
	}
}

func TestCargoInstalls(t *testing.T) {
	home := tree(t, map[string]string{".cargo/.crates2.json": `{"installs": {
		"mdbook 0.4.4 (registry+https://github.com/rust-lang/crates.io-index)": {"bins": ["mdbook"]},
		"hexyl 0.15.0 (sparse+https://index.crates.io/)": {"bins": ["hexyl"]},
		"gitu 0.1.0 (git+https://github.com/x/gitu#abc)": {"bins": ["gitu"]},
		"local 0.1.0 (path+file:///Users/a/local)": {"bins": ["local"]},
		"evil;rm 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)": {"bins": ["x"]},
		"two 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)": {"bins": ["zz", "$(id)"]}
	}}`})
	r := Collect(Env{CargoHome: filepath.Join(home, ".cargo")}, []Collector{CargoInstalls{}})
	equal(t, summary(r), []string{"hexyl@0.15.0", "mdbook@0.4.4", "two@1.0.0"})
	owners := map[string]string{}
	for _, p := range r.Packages {
		owners[p.Name] = p.Owner
	}
	if owners["mdbook"] != "mdbook" || owners["two"] != "" {
		t.Errorf("owners: %v", owners)
	}
	if len(r.Rejected) != 1 {
		t.Errorf("rejected: %+v", r.Rejected)
	}
}

func TestGems(t *testing.T) {
	home := tree(t, map[string]string{
		// chruby: the Ruby's own folder, with default gems, and its GEM_HOME.
		".rubies/ruby-3.4.2/bin/gem": "#!ruby\n",
		".rubies/ruby-3.4.2/lib/ruby/gems/3.4.0/specifications/default/rexml-3.2.5.gemspec": gemspec("rexml", "3.2.5"),
		".rubies/ruby-3.4.2/lib/ruby/gems/3.4.0/specifications/default/json-2.9.1.gemspec":  gemspec("json", "2.9.1"),
		".gem/ruby/3.4.2/specifications/rexml-3.3.9.gemspec":                                gemspec("rexml", "3.3.9"),
		".gem/ruby/3.4.2/specifications/rack-2.2.3.gemspec":                                 gemspec("rack", "2.2.3"),
		".gem/ruby/3.4.2/specifications/rack-2.2.10.gemspec":                                gemspec("rack", "2.2.10"),
		".gem/ruby/3.4.2/specifications/nokogiri-1.13.3-arm64-darwin.gemspec":               gemspec("nokogiri", "1.13.3"),
		".gem/ruby/3.4.2/specifications/evil.gemspec":                                       "s.name = `id`\n",
		// --user-install of a Ruby that is not installed: no gem program.
		".gem/ruby/9.9.0/specifications/puma-5.6.2.gemspec": gemspec("puma", "5.6.2"),
	})
	brew := tree(t, map[string]string{
		"Cellar/ruby/4.0.5/bin/gem": "#!ruby\n",
		"Cellar/ruby/4.0.5/lib/ruby/gems/4.0.0/specifications/default/rexml-3.4.4.gemspec": gemspec("rexml", "3.4.4"),
		"lib/ruby/gems/4.0.0/specifications/rack-3.1.0.gemspec":                            gemspec("rack", "3.1.0"),
	})
	link(t, filepath.Join(brew, "Cellar/ruby/4.0.5"), filepath.Join(brew, "opt/ruby"))
	system := tree(t, map[string]string{"Gems/2.6.0/specifications/rexml-3.1.9.gemspec": gemspec("rexml", "3.1.9")})

	env := Env{Home: home, BrewPrefixes: []string{brew}, RubyRoots: []RubyRoot{{"chruby", filepath.Join(home, ".rubies/*")}},
		SystemGemDirs: []string{filepath.Join(system, "Gems/*")}}
	r := Collect(env, []Collector{Gems{}})
	// The highest version of each gem per Ruby: rexml 3.3.9 shadows the
	// default 3.2.5, rack 2.2.10 shadows 2.2.3.
	equal(t, summary(r), []string{"json@2.9.1", "nokogiri@1.13.3", "puma@5.6.2", "rack@2.2.10", "rack@3.1.0", "rexml@3.3.9", "rexml@3.4.4"})
	got := map[string][3]string{}
	for _, p := range r.Packages {
		got[p.Name+"@"+p.Version] = [3]string{p.Manager, p.Owner, p.Tool}
	}
	want := map[string][3]string{
		"json@2.9.1":  {"chruby", filepath.Join(home, ".gem/ruby/3.4.2"), filepath.Join(home, ".rubies/ruby-3.4.2/bin/gem")},
		"rack@2.2.10": {"chruby", filepath.Join(home, ".gem/ruby/3.4.2"), filepath.Join(home, ".rubies/ruby-3.4.2/bin/gem")},
		"rexml@3.4.4": {"homebrew", filepath.Join(brew, "lib/ruby/gems/4.0.0"), filepath.Join(brew, "opt/ruby/bin/gem")},
		"rack@3.1.0":  {"homebrew", filepath.Join(brew, "lib/ruby/gems/4.0.0"), filepath.Join(brew, "opt/ruby/bin/gem")},
		"puma@5.6.2":  {"user", filepath.Join(home, ".gem/ruby/9.9.0"), ""},
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %v, want %v", k, got[k], w)
		}
	}
	if len(r.Rejected) != 1 {
		t.Errorf("rejected: %+v", r.Rejected)
	}
	if n := SystemGems(env); n != 1 {
		t.Errorf("system gems: %d", n)
	}
}

// The test binary is a Go binary: its main module is this one.
func TestGoBinaryMain(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in, _ := os.Open(exe)
	out, _ := os.OpenFile(filepath.Join(dir, "tool"), os.O_CREATE|os.O_WRONLY, 0o755)
	io.Copy(out, in)
	in.Close()
	out.Close()
	r := Collect(Env{GoBinDirs: []string{dir}}, []Collector{Installed{}})
	toml := false
	for _, p := range r.Packages {
		if p.Owner == "" {
			t.Errorf("%s: no owner", p.Name)
		}
		if p.Name == "stdlib" && p.Direct != nil {
			t.Error("stdlib is neither direct nor transitive")
		}
		if p.Name == "github.com/BurntSushi/toml" {
			toml = p.Direct != nil && !*p.Direct
		}
		// A test binary's main module is "(devel)": not inventoried.
		if p.Name == "github.com/heedguard/heedguard" && (p.Direct == nil || !*p.Direct) {
			t.Error("the main module is direct")
		}
	}
	if !toml {
		t.Error("a dependency of the binary is transitive")
	}
}
