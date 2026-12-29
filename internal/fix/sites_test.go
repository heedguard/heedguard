package fix

import (
	"slices"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/depscope"
	"github.com/heedguard/heedguard/internal/walk"
)

func TestSites(t *testing.T) {
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	repos := []walk.Repo{
		{Root: "/code/shop", Active: true},
		{Root: "/code/shop-wt", Worktree: true, MainRepo: "/code/shop"},
		{Root: "/code/old"},
	}
	direct := depscope.Entry{Relation: depscope.Direct, Scope: depscope.Production}
	trans := depscope.Entry{Relation: depscope.Transitive, RangesKnown: true, Ranges: []string{"^4.17.0"}}
	plan := func(name, ver, fix, path string, e depscope.Entry) Location {
		return Location{Ecosystem: "npm", Name: name, Version: ver, Source: "npm-lockfile", Format: "npm v3", Path: path, Entry: e}
	}
	rec := func(name, fx string) []*advisories.Record {
		return []*advisories.Record{record("R-"+name+fx, "npm", name, intro("0"), fixed(fx))}
	}
	var items []Item
	add := func(finding, repo string, recs []*advisories.Record, loc Location) {
		items = append(items, Item{Finding: finding, Loc: loc, Plan: For(recs, loc), Repo: repo})
	}
	add("F-1", "/code/shop", rec("lodash", "4.17.12"), plan("lodash", "4.17.10", "", "/code/shop/package-lock.json", direct))
	add("F-2", "/code/shop", rec("lodash", "4.17.21"), plan("lodash", "4.17.10", "", "/code/shop/package-lock.json", direct)) // same package, higher fix
	add("F-3", "/code/shop", rec("axios", "0.21.1"), plan("axios", "0.21.0", "", "/code/shop/package-lock.json", direct))
	add("F-4", "/code/shop", rec("minimist", "4.17.21"), plan("minimist", "4.17.10", "", "/code/shop/package-lock.json", trans))
	add("F-3", "/code/shop-wt", rec("axios", "0.21.1"), plan("axios", "0.21.0", "", "/code/shop-wt/package-lock.json", direct))
	add("F-5", "/code/old", rec("axios", "0.21.1"), plan("axios", "0.21.0", "", "/code/old/package-lock.json", direct))
	add("F-6", "/code/old", rec("never", "0"), Location{Ecosystem: "npm", Name: "never", Version: "1.0.0", Source: "npm-lockfile", Format: "npm v3", Path: "/code/old/package-lock.json"})
	loose := Location{Ecosystem: "npm", Name: "axios", Version: "0.21.0", Source: "npm-lockfile", Format: "npm v3", Path: "/tmp/x/package-lock.json", Entry: direct}
	items = append(items, Item{Finding: "F-3", Loc: loose, Plan: For(rec("axios", "0.21.1"), loose), ModTime: now.Add(-24 * time.Hour)})
	brew := Location{Ecosystem: "Homebrew", Name: "openssl@3", Version: "3.0.7", Source: "homebrew-formula", Path: "/opt/homebrew/Cellar/openssl@3/3.0.7/INSTALL_RECEIPT.json"}
	items = append(items, Item{Finding: "F-7", Loc: brew, Plan: For([]*advisories.Record{record("B", "Homebrew", "openssl@3", intro("0"), fixed("3.0.8"))}, brew)})

	sites, ids := Sites(items, repos, "local", now)
	byPath := map[string]int{}
	for i, s := range sites {
		byPath[s.Path] = i
	}
	if len(sites) != 4 {
		t.Fatalf("%d sites: %+v", len(sites), sites)
	}
	shop := sites[byPath["/code/shop"]]
	if shop.Kind != "repo" || shop.Active == nil || !*shop.Active || len(shop.Worktrees) != 1 || shop.Name != "shop" {
		t.Errorf("shop %+v", shop)
	}
	want := `cd -- '/code/shop' && npm install 'axios@0.21.1' 'lodash@4.17.21' && cd -- '/code/shop' && npm update 'minimist' && cd -- '/code/shop-wt' && npm install 'axios@0.21.1'`
	if shop.Command == nil || shop.Command.Text != want || shop.Command.Fixes != 4 || shop.Command.Template != "combined" {
		t.Errorf("shop command %+v\nwant %s", shop.Command, want)
	}
	checkSafe(t, "", shop.Command.Text)
	if ids[0] != shop.ID || ids[4] != shop.ID {
		t.Error("the worktree is not grouped with its repo")
	}
	old := sites[byPath["/code/old"]]
	if old.Active == nil || *old.Active || old.Command == nil || old.Command.Fixes != 1 {
		t.Errorf("old %+v %+v", old, old.Command)
	}
	if l := sites[byPath["/tmp/x"]]; l.Active == nil || !*l.Active {
		t.Errorf("loose folder %+v", l)
	}
	if b := sites[byPath["/opt/homebrew/Cellar/openssl@3"]]; b.Kind != "formula" || b.Command == nil || b.Command.Text != `brew upgrade 'openssl@3'` {
		t.Errorf("formula %+v", b)
	}
	// Stable IDs across runs.
	again, _ := Sites(items, repos, "local", now)
	for i := range sites {
		if again[i].ID != sites[i].ID {
			t.Error("site IDs change between runs")
		}
	}
}

func TestStatus(t *testing.T) {
	for _, c := range []struct {
		plans []Plan
		want  string
		dep   string
	}{
		{[]Plan{{Kind: None}}, "none_published", ""},
		{[]Plan{{Kind: None}, {Kind: Direct, Fixed: "2"}}, "available", ""},
		{[]Plan{{Kind: Range, Fixed: "2", DependsOn: "x"}, {Kind: Regenerate, Fixed: "2"}}, "available", ""},
		{[]Plan{{Kind: Range, Fixed: "2", DependsOn: "x"}}, "depends_on", "x"},
		{[]Plan{{Kind: Unknown, Fixed: "2", DependsOn: "y"}}, "depends_on", "y"}, // pnpm, uv
		{[]Plan{{Kind: Unknown}}, "none_published", ""},
	} {
		f := Status("npm", c.plans)
		if f.Status != c.want || f.DependsOn != c.dep || Available(f) != (c.want == "available") {
			t.Errorf("%+v: %+v", c.plans, f)
		}
	}
}

// Every installed branch gets its own fixed version, in version order, and
// a change of major version is told (vite, CVE-2025-31125).
func TestFixedPerLocation(t *testing.T) {
	rec := record("GHSA-4r4m-qw57-chr8", "npm", "vite", intro("0"), fixed("4.5.11"), intro("5.0.0"), fixed("5.4.16"), intro("10.0.0"), fixed("10.1.3"))
	var plans []Plan
	for _, c := range []struct {
		installed, fixed string
		major            bool
	}{{"10.0.1", "10.1.3", false}, {"3.2.5", "4.5.11", true}, {"4.5.9", "4.5.11", false}, {"5.0.12", "5.4.16", false}} {
		p := For([]*advisories.Record{rec}, Location{Ecosystem: "npm", Name: "vite", Version: c.installed,
			Path: "/r/package-lock.json", Source: "npm-lockfile", Format: "npm v3", Entry: depscope.Entry{Relation: depscope.Direct}})
		if p.Fixed != c.fixed || Major("npm", c.installed, p.Fixed) != c.major {
			t.Errorf("%s: fixed %s, major %v", c.installed, p.Fixed, Major("npm", c.installed, p.Fixed))
		}
		plans = append(plans, p)
	}
	if got := Status("npm", plans).Versions; !slices.Equal(got, []string{"4.5.11", "5.4.16", "10.1.3"}) {
		t.Errorf("versions %v", got)
	}
	if Major("Homebrew", "3.6.1", "4.0.0") || Major("npm", "3.2.5", "") {
		t.Error("major told where it means nothing")
	}
}

// One site per global tool: a pipx or uv tool environment, a crate cargo installed,
// the gem folder of a Ruby; gems of one folder share one command.
func TestGlobalSites(t *testing.T) {
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	gem := func(name, fx string) Item {
		loc := Location{Ecosystem: "RubyGems", Name: name, Version: "1.0.0", Source: "gem-installed", Manager: "chruby",
			Owner: "/Users/a/.gem/ruby/3.4.2", Tool: "/Users/a/.rubies/ruby-3.4.2/bin/gem", Path: "/Users/a/.gem/ruby/3.4.2/specifications/" + name + "-1.0.0.gemspec"}
		return Item{Finding: "F-" + name, Loc: loc, Plan: For([]*advisories.Record{record("G-"+name, "RubyGems", name, intro("0"), fixed(fx))}, loc)}
	}
	pipx := Location{Ecosystem: "PyPI", Name: "requests", Version: "2.25.0", Source: "pipx", Owner: "httpie",
		Path: "/Users/a/.local/pipx/venvs/httpie/lib/python3.12/site-packages/requests-2.25.0.dist-info/METADATA", Entry: depscope.Entry{Relation: depscope.Transitive}}
	cargo := Location{Ecosystem: "crates.io", Name: "mdbook", Version: "0.4.4", Source: "cargo-install", Owner: "mdbook", Path: "/Users/a/.cargo/.crates2.json"}
	uv := func(name, fx string, rel string) Item {
		loc := Location{Ecosystem: "PyPI", Name: name, Version: "1.0.0", Source: "uv-tool", Owner: "black",
			Path: "/Users/a/.local/share/uv/tools/black/lib/python3.12/site-packages/" + name + "-1.0.0.dist-info/METADATA", Entry: depscope.Entry{Relation: rel}}
		return Item{Finding: "F-uv-" + name, Loc: loc, Plan: For([]*advisories.Record{record("U-"+name, "PyPI", name, intro("0"), fixed(fx))}, loc)}
	}
	items := []Item{gem("rack", "2.2.8"), gem("rexml", "3.3.9"),
		uv("black", "24.3.0", depscope.Direct), uv("click", "8.1.0", depscope.Transitive), uv("pathspec", "1.0.1", depscope.Transitive),
		{Finding: "F-p", Loc: pipx, Plan: For([]*advisories.Record{record("P", "PyPI", "requests", intro("0"), fixed("2.31.0"))}, pipx)},
		{Finding: "F-c", Loc: cargo, Plan: For([]*advisories.Record{record("C", "crates.io", "mdbook", intro("0"), fixed("0.4.5"))}, cargo)}}
	sites, _ := Sites(items, nil, "local", now)
	got := map[string]string{}
	for _, s := range sites {
		cmd := ""
		if s.Command != nil {
			cmd = s.Command.Text
		}
		got[s.Kind+" "+s.Name+" "+s.Path] = cmd
	}
	want := map[string]string{
		"global chruby gems 3.4.2 /Users/a/.gem/ruby/3.4.2": `'/Users/a/.rubies/ruby-3.4.2/bin/gem' install --install-dir '/Users/a/.gem/ruby/3.4.2' 'rack:2.2.8' 'rexml:3.3.9'`,
		"global black /Users/a/.local/share/uv/tools/black": `uv tool upgrade 'black>=24.3.0' && uv tool upgrade 'black' --upgrade-package 'click>=8.1.0' --upgrade-package 'pathspec>=1.0.1'`,
		"global httpie /Users/a/.local/pipx/venvs/httpie":   `pipx runpip 'httpie' install 'requests==2.31.0'`,
		"global mdbook /Users/a/.cargo/bin/mdbook":          `cargo install --locked 'mdbook@0.4.5'`,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %q, want %q (sites %v)", k, got[k], w, got)
		}
	}
}

// uv lock takes one package per --upgrade-package, so a command for several
// repeats it.
func TestUVLockSiteRepeatsTheOption(t *testing.T) {
	var items []Item
	for _, name := range []string{"requests", "jinja2"} {
		loc := Location{Ecosystem: "PyPI", Name: name, Version: "1.0.0", Source: "pypi-lockfile", Format: "uv", Path: "/code/x/uv.lock",
			Entry: depscope.Entry{Relation: depscope.Direct, RangesKnown: true, Ranges: []string{">=1"}, Declared: []string{">=1"}}}
		items = append(items, Item{Finding: "F-" + name, Loc: loc, Repo: "/code/x",
			Plan: For([]*advisories.Record{record("R-"+name, "PyPI", name, intro("0"), fixed("1.2.0"))}, loc)})
	}
	sites, _ := Sites(items, []walk.Repo{{Root: "/code/x"}}, "local", time.Now())
	want := `cd -- '/code/x' && uv lock --upgrade-package 'jinja2==1.2.0' --upgrade-package 'requests==1.2.0'`
	if len(sites) != 1 || sites[0].Command == nil || sites[0].Command.Text != want {
		t.Errorf("%+v", sites)
	}
}

// Findings on one crate that ask for different versions share one command:
// after a first cargo update, the crate is no longer at the version the
// next one names.
func TestCargoSiteMergesVersions(t *testing.T) {
	loc := Location{Ecosystem: "crates.io", Name: "openssl", Version: "0.10.54", Source: "cargo-lockfile", Format: "cargo",
		Path: "/code/x/Cargo.lock", Entry: depscope.Entry{Relation: depscope.Direct}}
	var items []Item
	for _, fx := range []string{"0.10.55", "0.10.80", "0.10.66"} {
		items = append(items, Item{Finding: "F-" + fx, Loc: loc, Repo: "/code/x",
			Plan: For([]*advisories.Record{record("R-"+fx, "crates.io", "openssl", intro("0"), fixed(fx))}, loc)})
	}
	sites, _ := Sites(items, []walk.Repo{{Root: "/code/x"}}, "local", time.Now())
	want := `cd -- '/code/x' && cargo update -p 'openssl@0.10.54' --precise '0.10.80'`
	if len(sites) != 1 || sites[0].Command == nil || sites[0].Command.Text != want || sites[0].Command.Fixes != 3 {
		t.Errorf("%+v", sites)
	}
}

// A repo's command leaves out its test data; a repo with nothing else has
// none.
func TestSitesLeaveOutTestData(t *testing.T) {
	item := func(repo, dir string, test bool) Item {
		loc := Location{Ecosystem: "crates.io", Name: "openssl", Version: "0.10.54", Source: "cargo-lockfile", Format: "cargo",
			Path: dir + "/Cargo.lock", Entry: depscope.Entry{Relation: depscope.Direct}}
		return Item{Finding: "F-" + dir, Loc: loc, Repo: repo, TestData: test,
			Plan: For([]*advisories.Record{record("R", "crates.io", "openssl", intro("0"), fixed("0.10.55"))}, loc)}
	}
	items := []Item{item("/code/x", "/code/x/testdata/a", true), item("/code/x", "/code/x", false), item("/code/y", "/code/y/testdata", true)}
	sites, ids := Sites(items, []walk.Repo{{Root: "/code/x"}, {Root: "/code/y"}}, "local", time.Now())
	if len(sites) != 2 || ids[0] != ids[1] || ids[0] == ids[2] {
		t.Fatalf("%+v %v", sites, ids)
	}
	want := `cd -- '/code/x' && cargo update -p 'openssl@0.10.54' --precise '0.10.55'`
	if c := sites[0].Command; c == nil || c.Text != want || c.Fixes != 1 {
		t.Errorf("x: %+v", c)
	}
	if sites[1].Command != nil {
		t.Errorf("y: %+v", sites[1].Command)
	}
}
