package depscope

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// line renders an entry as "name version relation scope via=… chain=… ranges=…".
func line(e Entry) string {
	s := strings.Join([]string{e.Name, e.Version, e.Relation, e.Scope}, " ")
	if len(e.Via) > 0 {
		s += " via=" + strings.Join(e.Via, ",")
	}
	if len(e.Chain) > 0 {
		s += " chain=" + strings.Join(e.Chain, ">")
	}
	if len(e.Ranges) > 0 {
		s += " ranges=" + strings.Join(e.Ranges, "|")
	}
	return s
}

func TestClassify(t *testing.T) {
	cases := []struct {
		file, format string
		ranges       bool
		want         []string
	}{
		{"npm3/package-lock.json", "npm v3", true, []string{
			"a 1.2.0 direct production",
			"b 2.0.0 direct production",
			"c 3.0.0 direct development",
			"devonly 4.0.1 transitive development via=jest chain=jest@29.0.0>devonly@4.0.1 ranges=~4.0.0",
			// devOptional: installed even without dev dependencies.
			"fsevents 2.3.3 transitive production via=jest chain=jest@29.0.0>fsevents@2.3.3 ranges=^2.0.0",
			"jest 29.0.0 direct development",
			"orphan 0.0.1 unknown production",
			"shared 1.1.0 transitive production via=a,b,c chain=a@1.2.0>shared@1.1.0 ranges=^1.0.0|^1.1.0",
		}},
		{"npm1/package-lock.json", "npm v1", true, []string{
			"a 1.0.0 direct production",
			"b 1.0.0 transitive development via=t chain=t@5.0.0>b@1.0.0 ranges=^1.0.0",
			"b 2.0.0 transitive production via=a chain=a@1.0.0>b@2.0.0 ranges=^2.0.0",
			"t 5.0.0 direct development",
		}},
		{"pnpm9/pnpm-lock.yaml", "pnpm v9.0", false, []string{
			"a 1.2.0 direct production",
			"d 1.0.0 direct production",
			"devonly 4.0.0 transitive development via=t chain=t@5.0.0>devonly@4.0.0",
			"orphan 0.1.0 unknown production",
			"peer 2.0.0 transitive production via=d chain=d@1.0.0>peer@2.0.0",
			"real 3.0.0 direct production",
			"shared 1.0.0 transitive production via=a,t chain=a@1.2.0>shared@1.0.0",
			"t 5.0.0 direct development",
		}},
		{"pnpm6/pnpm-lock.yaml", "pnpm v6.0", false, []string{
			"a 1.2.0 direct production",
			// No dev flag: reachable from both, so production.
			"shared 1.0.0 transitive production via=a,t chain=a@1.2.0>shared@1.0.0",
			"t 5.0.0 direct development",
		}},
		{"yarn/yarn.lock", "yarn v1", true, []string{
			"@scope/t 5.0.0 direct development",
			"a 1.2.0 direct production",
			"devonly 4.0.1 transitive development via=@scope/t chain=@scope/t@5.0.0>devonly@4.0.1 ranges=~4.0.0",
			"orphan 0.1.0 unknown production",
			"shared 1.1.0 transitive production via=@scope/t,a chain=a@1.2.0>shared@1.1.0 ranges=^1.0.0|^1.1.0",
		}},
		{"bun/bun.lock", "bun", true, []string{
			"a 1.2.0 direct production",
			"b 2.0.0 direct production",
			"devonly 4.0.1 transitive development via=t chain=t@5.0.0>devonly@4.0.1 ranges=~4.0.0",
			"shared 1.0.0 transitive production via=a chain=a@1.2.0>shared@1.0.0 ranges=^1.0.0",
			"shared 2.0.0 transitive development via=t chain=t@5.0.0>shared@2.0.0 ranges=^2.0.0",
			"t 5.0.0 direct development",
		}},
		{"poetry/poetry.lock", "poetry", true, []string{
			"charset-normalizer 3.3.2 transitive production via=requests chain=requests@2.31.0>charset-normalizer@3.3.2 ranges=>=2,<4",
			"colorama 0.4.6 transitive development via=pytest chain=pytest@7.4.0>colorama@0.4.6 ranges=*",
			"pluggy 1.3.0 transitive development via=pytest chain=pytest@7.4.0>pluggy@1.3.0 ranges=>=0.12,<2.0",
			"pytest 7.4.0 direct development",
			"requests 2.31.0 direct production",
			"urllib3 2.0.7 transitive production via=requests chain=requests@2.31.0>urllib3@2.0.7 ranges=>=1.21.1,<3",
		}},
		{"uv/uv.lock", "uv", false, []string{
			"anyio 4.4.0 transitive production via=httpx chain=httpx@0.27.0>anyio@4.4.0",
			"httpx 0.27.0 direct production",
			"iniconfig 2.0.0 transitive development via=pytest chain=pytest@8.0.0>iniconfig@2.0.0",
			"pytest 8.0.0 direct development",
		}},
		{"pdm/pdm.lock", "pdm", true, []string{
			"click 8.1.7 direct production",
			// pdm says which groups need it: default, so production.
			"colorama 0.4.6 transitive production via=click,pytest chain=click@8.1.7>colorama@0.4.6",
			"iniconfig 2.0.0 transitive development via=pytest chain=pytest@8.0.0>iniconfig@2.0.0 ranges=>=1.0",
			"pytest 8.0.0 direct development",
		}},
		{"pipenv/Pipfile.lock", "Pipfile.lock", false, []string{
			"flask 3.0.0 direct production",
			"pytest 8.0.0 direct development",
			"werkzeug 3.0.1 transitive production",
		}},
		{"gomod/go.mod", "go.mod", false, []string{
			"github.com/pkg/errors 0.9.1 direct production",
			"golang.org/x/net 0.20.0 transitive production",
		}},
		// Workspace: the root crate and crates/cli. serde is production in
		// one member and development in the other: production. The git
		// crate is there too; the inventory leaves it out.
		{"cargo/Cargo.lock", "cargo", false, []string{
			"bytes 1.6.0 transitive production via=http chain=http@0.2.12>bytes@1.6.0",
			"clap 4.5.4 direct production",
			"http 0.2.12 direct production",
			"insta 1.38.0 direct development",
			"libc 0.2.154 direct production",
			"serde 0.9.15 unknown production",
			"serde 1.0.200 direct production",
			"similar 2.5.0 transitive development via=insta chain=insta@1.38.0>similar@2.5.0",
			"tempfile 3.10.1 direct development",
		}},
		{"bundler/Gemfile.lock", "bundler", true, []string{
			"debug 1.9.2 direct development",
			"mygem 0.1.0 direct production",
			"nio4r 2.7.3 transitive production via=puma chain=puma@6.4.2>nio4r@2.7.3 ranges=~> 2.0",
			"nokogiri 1.16.5 transitive production via=rails chain=rails@7.0.8>nokogiri@1.16.5 ranges=>= 1.6",
			"pg 1.5.6 direct production",
			"puma 6.4.2 direct production",
			"racc 1.7.3 transitive production via=rails chain=rails@7.0.8>nokogiri@1.16.5>racc@1.7.3 ranges=~> 1.4",
			"rack 2.2.9 transitive production via=mygem,rails,rspec-rails chain=mygem@0.1.0>rack@2.2.9 ranges=>= 0|>= 2.0|>= 2.2.4, < 3",
			"rails 7.0.8 direct production",
			"rspec-rails 6.1.2 direct development",
			"rubocop 1.63.5 direct development",
		}},
		{"cycle/package-lock.json", "npm v3", true, []string{
			"a 1.0.0 direct production ranges=^1.0.0",
			"b 1.0.0 transitive production via=a chain=a@1.0.0>b@1.0.0 ranges=^1.0.0",
		}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			l, err := Classify(filepath.Join("testdata", c.file))
			if err != nil {
				t.Fatal(err)
			}
			if l.Format != c.format || l.Note != "" {
				t.Errorf("format %q note %q, want %q and no note", l.Format, l.Note, c.format)
			}
			var got []string
			for _, e := range l.Entries() {
				got = append(got, line(e))
				if e.RangesKnown != c.ranges {
					t.Errorf("%s: RangesKnown %v", e.Name, e.RangesKnown)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("got\n\t%s\nwant\n\t%s", strings.Join(got, "\n\t"), strings.Join(c.want, "\n\t"))
			}
		})
	}
}

func TestLookup(t *testing.T) {
	l, err := Classify("testdata/poetry/poetry.lock")
	if err != nil {
		t.Fatal(err)
	}
	// PyPI names compare normalized (PEP 503).
	if e := l.Lookup("Charset_Normalizer", "3.3.2"); e.Relation != Transitive {
		t.Errorf("%+v", e)
	}
	if e := l.Lookup("not-there", "1.0"); e.Relation != Unknown || e.Scope != Production {
		t.Errorf("%+v", e)
	}
	r, err := Classify("testdata/requirements.txt")
	if err != nil {
		t.Fatal(err)
	}
	if e := r.Lookup("django", "4.2.1"); e.Relation != Unknown || e.Scope != Production || r.Note == "" {
		t.Errorf("%+v %q", e, r.Note)
	}
}

// Without the manifest next to it, a lockfile that needs one cannot say what
// is direct: every entry is production with an unknown relation,
// unless the lockfile itself marks development.
func TestNoManifest(t *testing.T) {
	for _, f := range []string{"yarn/yarn.lock", "npm1/package-lock.json", "poetry/poetry.lock", "pdm/pdm.lock", "pipenv/Pipfile.lock"} {
		t.Run(f, func(t *testing.T) {
			dir := t.TempDir()
			b, err := os.ReadFile(filepath.Join("testdata", f))
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, filepath.Base(f))
			os.WriteFile(p, b, 0o644)
			l, err := Classify(p)
			if err != nil {
				t.Fatal(err)
			}
			if l.Note == "" {
				t.Error("no note")
			}
			for _, e := range l.Entries() {
				if e.Relation != Unknown {
					t.Errorf("%s", line(e))
				}
				dev := e.Scope == Development
				lockSaysDev := (f == "npm1/package-lock.json" && e.Name == "t") ||
					(f == "npm1/package-lock.json" && e.Version == "1.0.0" && e.Name == "b") ||
					(f == "pdm/pdm.lock" && (e.Name == "pytest" || e.Name == "iniconfig")) ||
					(f == "pipenv/Pipfile.lock" && e.Name == "pytest")
				if dev != lockSaysDev {
					t.Errorf("%s", line(e))
				}
			}
		})
	}
}

func TestHostile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	// Not JSON, not YAML: an error, never a panic.
	for _, n := range []string{"package-lock.json", "pnpm-lock.yaml", "bun.lock", "poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "Cargo.lock"} {
		if _, err := Classify(write(n, "{[}: \x00")); err == nil {
			t.Errorf("%s: no error", n)
		}
	}
	// A big file is refused before parsing.
	p := filepath.Join(dir, "big", "yarn.lock")
	os.MkdirAll(filepath.Dir(p), 0o755)
	f, _ := os.Create(p)
	f.Truncate(MaxFileSize + 1)
	f.Close()
	if _, err := Classify(p); err == nil {
		t.Error("big file accepted")
	}
	// Yarn berry and old pnpm are not guessed at.
	for n, s := range map[string]string{"yarn.lock": "# berry\n\n__metadata:\n  version: 6\n", "pnpm-lock.yaml": "lockfileVersion: 5.4\n"} {
		l, err := Classify(write(n, s))
		if err != nil || l.Note == "" || len(l.Entries()) != 0 {
			t.Errorf("%s: %v %+v", n, err, l)
		}
	}
	if _, err := Classify(write("build.gradle", "")); err == nil {
		t.Error("unknown file accepted")
	}
	// A Cargo.lock that is not TOML is an error; a Gemfile.lock of noise
	// has no entries.
	if _, err := Classify(write("Cargo.lock", "{[}: \x00")); err == nil {
		t.Error("Cargo.lock: no error")
	}
	if l, err := Classify(write("Gemfile.lock", "GEM\n    (\n      \x00\n    a b (1)\n")); err != nil || len(l.Entries()) != 0 {
		t.Errorf("Gemfile.lock: %v %v", err, l.Entries())
	}
}

func TestNodeLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("# yarn lockfile v1\n\n")
	for i := range MaxNodes + 1 {
		b.WriteString("p" + strconv.Itoa(i) + "@^1:\n  version \"1.0.0\"\n\n")
	}
	p := filepath.Join(t.TempDir(), "yarn.lock")
	os.WriteFile(p, []byte(b.String()), 0o644)
	l, err := Classify(p)
	if err != nil {
		t.Fatal(err)
	}
	if l.Note == "" || len(l.Entries()) != 0 {
		t.Errorf("note %q, %d entries", l.Note, len(l.Entries()))
	}
	if e := l.Lookup("p1", "1.0.0"); e.Relation != Unknown || e.Scope != Production {
		t.Errorf("%+v", e)
	}
}

// What a go.mod's vendor folder needs after a change.
func TestGoVendorFormat(t *testing.T) {
	const mod, ws = "# golang.org/x/net v0.1.0\n", "## workspace\n# golang.org/x/net v0.1.0\n"
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"none", nil, GoMod},
		{"folder without modules.txt", map[string]string{"w/m/vendor/x.go": ""}, GoMod},
		{"module", map[string]string{"w/m/vendor/modules.txt": mod}, GoModVendor},
		{"module in a workspace", map[string]string{"w/m/vendor/modules.txt": mod, "w/go.work": ""}, GoModVendorOff},
		{"workspace", map[string]string{"w/vendor/modules.txt": ws, "w/go.work": ""}, GoWorkVendor},
		{"workspace at the module", map[string]string{"w/m/vendor/modules.txt": ws, "w/m/go.work": ""}, GoWorkVendor},
		{"workspace without vendor", map[string]string{"w/go.work": ""}, GoMod},
	} {
		dir := t.TempDir()
		files := map[string]string{"w/m/go.mod": "module m\n\nrequire golang.org/x/net v0.1.0\n"}
		for p, s := range c.files {
			files[p] = s
		}
		for p, s := range files {
			p = filepath.Join(dir, p)
			os.MkdirAll(filepath.Dir(p), 0o755)
			os.WriteFile(p, []byte(s), 0o644)
		}
		l, err := Classify(filepath.Join(dir, "w/m/go.mod"))
		if err != nil || l.Format != c.want {
			t.Errorf("%s: %+v %v, want %q", c.name, l, err, c.want)
		}
	}
}

// Direct entries name the importer that declares them, so a fix command
// can target its workspace.
func TestImporters(t *testing.T) {
	for _, c := range []struct {
		file, name, version string
		importers, declared []string
	}{
		{"testdata/npm3/package-lock.json", "a", "1.2.0", []string{""}, []string{"^1.0.0"}},
		{"testdata/npm3/package-lock.json", "b", "2.0.0", []string{"packages/web"}, []string{"^2.0.0"}},
		{"testdata/pnpm9/pnpm-lock.yaml", "a", "1.2.0", []string{""}, []string{"^1.0.0"}},
		{"testdata/pnpm9/pnpm-lock.yaml", "d", "1.0.0", []string{"packages/web"}, []string{"^1.0.0"}},
		{"testdata/bun/bun.lock", "b", "2.0.0", []string{"packages/web"}, []string{"^2.0.0"}},
		{"testdata/yarn/yarn.lock", "a", "1.2.0", []string{""}, []string{"^1.0.0"}},
		// Python: poetry's from pyproject.toml, uv's from its own
		// copy in uv.lock; no specifier is any version.
		{"testdata/poetry/poetry.lock", "requests", "2.31.0", []string{""}, []string{"^2.31"}},
		{"testdata/poetry/poetry.lock", "pytest", "7.4.0", []string{""}, []string{"^7.4"}},
		{"testdata/uv/uv.lock", "httpx", "0.27.0", []string{"app"}, []string{">=0.27"}},
		{"testdata/uv/uv.lock", "pytest", "8.0.0", []string{"app"}, []string{"*"}},
	} {
		l, err := Classify(c.file)
		if err != nil {
			t.Fatal(err)
		}
		e := l.Lookup(c.name, c.version)
		if !slices.Equal(e.Importers, c.importers) || !slices.Equal(e.Declared, c.declared) {
			t.Errorf("%s %s: %q %q", c.file, c.name, e.Importers, e.Declared)
		}
	}
}

// What the Gemfile declares of a gem's own dependencies limits where the
// gem can go.
func TestBundlerPinned(t *testing.T) {
	p := filepath.Join(t.TempDir(), "Gemfile.lock")
	if err := os.WriteFile(p, []byte(`GEM
  specs:
    activesupport (6.0.6.1)
      i18n (>= 0.7, < 2)
      minitest (~> 5.1)
      tzinfo (~> 1.1)
    i18n (0.9.5)
    jemoji (0.12.0)
      activesupport (>= 4.0)
    minitest (5.14.4)
    tzinfo (1.2.11)

DEPENDENCIES
  i18n
  jemoji
  tzinfo (~> 1.2)
`), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Classify(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range l.Entries() {
		want := []Requirement(nil)
		if e.Name == "activesupport" {
			want = []Requirement{{"i18n", ">= 0"}, {"tzinfo", "~> 1.2"}}
		}
		if !slices.Equal(e.Pinned, want) {
			t.Errorf("%s: %v", e.Name, e.Pinned)
		}
	}
}

// An entry names the installed packages that ask for it and with which
// range, peers included. pnpm keeps only the peers' ranges, and
// those do not count as the entry's Ranges.
func TestRequiredBy(t *testing.T) {
	for _, c := range []struct {
		file, name, version string
		want                []Requirement
		ranges              []string
	}{
		{"testdata/pnpm9/pnpm-lock.yaml", "peer", "2.0.0", []Requirement{{"d", ">=2.0.0 <3"}}, nil},
		{"testdata/pnpm9/pnpm-lock.yaml", "a", "1.2.0", nil, nil},
		{"testdata/yarn/yarn.lock", "shared", "1.1.0", []Requirement{{"@scope/t", "^1.1.0"}, {"a", "^1.0.0"}}, []string{"^1.0.0", "^1.1.0"}},
	} {
		l, err := Classify(c.file)
		if err != nil {
			t.Fatal(err)
		}
		e := l.Lookup(c.name, c.version)
		if !slices.Equal(e.RequiredBy, c.want) || !slices.Equal(e.Ranges, c.ranges) {
			t.Errorf("%s %s: %v %v", c.file, c.name, e.RequiredBy, e.Ranges)
		}
	}
}
