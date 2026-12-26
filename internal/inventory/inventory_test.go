package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// tree writes files (path → content) under a new temporary folder.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(p, "/") {
			if err := os.MkdirAll(full, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func link(t *testing.T, target, at string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}

// summary is "name@version" for each package, sorted.
func summary(r *Result) []string {
	var s []string
	for _, p := range r.Packages {
		s = append(s, p.Name+"@"+p.Version)
	}
	sort.Strings(s)
	return s
}

func reasons(r *Result) map[string]string {
	m := map[string]string{}
	for _, x := range r.Rejected {
		m[filepath.Base(x.Location)] = x.Reason
	}
	return m
}

func equal(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func xmlPlist(kv ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>`)
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteString("<key>" + kv[i] + "</key><string>" + kv[i+1] + "</string>")
	}
	b.WriteString("</dict></plist>")
	return b.String()
}

func TestPlist(t *testing.T) {
	for _, f := range []string{"testdata/Info.xml.plist", "testdata/Info.binary.plist"} {
		m, err := readPlistStrings(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if m["CFBundleIdentifier"] != "org.example.Écrire" || m["CFBundleName"] != "Écrire 写" ||
			m["CFBundleShortVersionString"] != "2.4.1" || m["CFBundleVersion"] != "2401" {
			t.Errorf("%s: %v", f, m)
		}
		if _, ok := m["CFBundleTypeName"]; ok {
			t.Errorf("%s: nested key leaked to the top level", f)
		}
	}
}

func TestBinaryPlistRejectsGarbage(t *testing.T) {
	good, err := os.ReadFile("testdata/Info.binary.plist")
	if err != nil {
		t.Fatal(err)
	}
	// Truncations and corrupted trailers must fail cleanly, never panic.
	for n := 0; n < len(good); n++ {
		_, _ = parseBinaryPlist(good[:n])
	}
	for i := len(good) - 32; i < len(good); i++ {
		for _, v := range []byte{0, 1, 0x7f, 0xff} {
			b := append([]byte(nil), good...)
			b[i] = v
			_, _ = parseBinaryPlist(b)
		}
	}
	for i := 8; i < len(good)-32; i++ {
		b := append([]byte(nil), good...)
		b[i] ^= 0xff
		_, _ = parseBinaryPlist(b)
	}
}

func TestCasks(t *testing.T) {
	receipt := `{"installed_on_request":true,"source":{"tap":"homebrew/cask"}}`
	root := tree(t, map[string]string{
		"Caskroom/skim/1.7.6/Skim.app/":                                    "",
		"Caskroom/skim/.metadata/1.7.6/20241119133933.974/Casks/skim.json": "{}",
		"Caskroom/skim/.metadata/INSTALL_RECEIPT.json":                     receipt,
		"Caskroom/ghostty@tip/15889,9e080c5a/":                             "",
		"Caskroom/ghostty@tip/.metadata/15889,9e080c5a/":                   "",
		"Caskroom/stray/1.0/":                                              "", // no metadata
		"Caskroom/Bad Token/1.0/":                                          "",
		"Caskroom/evil/1.0;rm -rf/":                                        "",
		"Caskroom/evil/.metadata/1.0;rm -rf/":                              "",
		"Caskroom/.hidden/1.0/":                                            "",
	})
	r := Collect(Env{BrewPrefixes: []string{root, filepath.Join(root, "missing")}}, []Collector{Casks{}})
	equal(t, summary(r), []string{"ghostty@tip@15889,9e080c5a", "skim@1.7.6"})
	for _, p := range r.Packages {
		if p.Name == "skim" && (p.Direct == nil || !*p.Direct || p.Tap != "homebrew/cask") {
			t.Errorf("skim receipt not read: %+v", p)
		}
		if p.Name == "ghostty@tip" && p.Direct != nil {
			t.Errorf("ghostty has no receipt: %+v", p)
		}
	}
	got := reasons(r)
	if got["1.0"] != "no metadata for this version" || !strings.Contains(got["Bad Token"], "bad cask token") ||
		!strings.Contains(got["1.0;rm -rf"], "bad cask version") {
		t.Errorf("rejected: %v", got)
	}
}

func TestApps(t *testing.T) {
	sys := tree(t, map[string]string{
		"Cryptexes/Safari.app/Contents/Info.plist": xmlPlist("CFBundleIdentifier", "com.apple.Safari", "CFBundleShortVersionString", "26.2"),
	})
	outside := tree(t, map[string]string{
		"Evil.app/Contents/Info.plist": xmlPlist("CFBundleIdentifier", "com.evil", "CFBundleShortVersionString", "1"),
	})
	apps := tree(t, map[string]string{
		"Zed.app/Contents/Info.plist": xmlPlist("CFBundleIdentifier", "dev.zed.Zed", "CFBundleShortVersionString", "0.200.4", "CFBundleName", "Zed"),
		// Bundles inside bundles are not apps of their own.
		"Zed.app/Contents/Helpers/Helper.app/Contents/Info.plist": xmlPlist("CFBundleIdentifier", "dev.zed.Helper", "CFBundleShortVersionString", "1"),
		"Utilities/Tool.app/Contents/Info.plist":                  xmlPlist("CFBundleIdentifier", "org.tool", "CFBundleVersion", "77"),
		"Vendor/Sub/Deep.app/Contents/Info.plist":                 xmlPlist("CFBundleIdentifier", "org.deep", "CFBundleShortVersionString", "3"),
		"A/B/C/TooDeep.app/Contents/Info.plist":                   xmlPlist("CFBundleIdentifier", "org.toodeep", "CFBundleShortVersionString", "3"),
		"Bank.app/Wrapper/Bank.app/Info.plist":                    xmlPlist("CFBundleIdentifier", "com.bank.ios", "CFBundleShortVersionString", "9.1", "CFBundleDisplayName", "Bank"),
		"Debug.app.dSYM/Contents/Info.plist":                      xmlPlist("CFBundleIdentifier", "dsym", "CFBundleShortVersionString", "1"),
		"Broken.app/Contents/":                                    "",
		"Weird.app/Contents/Info.plist":                           xmlPlist("CFBundleIdentifier", "bad id;x", "CFBundleShortVersionString", "1"),
	})
	link(t, filepath.Join(sys, "Cryptexes/Safari.app"), filepath.Join(apps, "Safari.app"))
	link(t, filepath.Join(outside, "Evil.app"), filepath.Join(apps, "Evil.app"))
	bin, err := os.ReadFile("testdata/Info.binary.plist")
	if err != nil {
		t.Fatal(err)
	}
	// A binary Info.plist whose identifier is not ASCII is rejected, not mangled.
	if err := os.MkdirAll(filepath.Join(apps, "Bin.app/Contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(apps, "Bin.app/Contents/Info.plist"), bin, 0o644); err != nil {
		t.Fatal(err)
	}

	r := Collect(Env{AppDirs: []string{apps}, LinkRoots: []string{sys}}, []Collector{Apps{}})
	equal(t, summary(r), []string{"com.apple.Safari@26.2", "com.bank.ios@9.1", "dev.zed.Zed@0.200.4", "org.deep@3", "org.tool@77"})
	for _, p := range r.Packages {
		if p.Name == "com.bank.ios" && (p.Kind != "ios" || p.Title != "Bank") {
			t.Errorf("ios app: %+v", p)
		}
		if p.Name == "com.apple.Safari" && p.Location != filepath.Join(apps, "Safari.app") {
			t.Errorf("Safari should be listed where it is linked: %+v", p)
		}
	}
	got := reasons(r)
	if got["Evil.app"] != "app link points outside the allowed folders" || got["Broken.app"] != "no readable Info.plist" ||
		!strings.Contains(got["Weird.app"], "bad bundle identifier") || !strings.Contains(got["Bin.app"], "bad bundle identifier") {
		t.Errorf("rejected: %v", got)
	}
}

func pkgJSON(name, ver string) string {
	b, _ := json.Marshal(map[string]string{"name": name, "version": ver})
	return string(b)
}

func TestNPMGlobal(t *testing.T) {
	home := tree(t, map[string]string{
		".npmrc": "registry=https://example.org\nprefix = ~/.npm-global\n",
		".npm-global/lib/node_modules/eslint/package.json":                                                pkgJSON("eslint", "9.0.0"),
		".volta/tools/image/packages/vercel/lib/node_modules/vercel/package.json":                         pkgJSON("vercel", "50.1.0"),
		".volta/tools/image/packages/vercel/lib/node_modules/vercel/node_modules/tar/package.json":        pkgJSON("tar", "7.4.3"),
		".volta/tools/image/packages/@stripe/cli/lib/node_modules/@stripe/cli/package.json":               pkgJSON("@stripe/cli", "1.2.3"),
		".volta/tools/image/node/26.15.0/lib/node_modules/npm/package.json":                               pkgJSON("npm", "12.0.1"),
		".volta/tools/image/node/26.15.0/lib/node_modules/.bin/":                                          "",
		".volta/tools/image/node/26.15.0/lib/node_modules/npm/node_modules/@npmcli/arborist/package.json": pkgJSON("@npmcli/arborist", "9.0.0"),
		".volta/tools/image/node/26.15.0/lib/node_modules/bad/package.json":                               pkgJSON("bad name", "1.0.0"),
		".volta/tools/image/node/26.15.0/lib/node_modules/broken/package.json":                            "{",
		".volta/tools/image/node/26.15.0/lib/node_modules/nopkg/":                                         "",
		".nvm/versions/node/v20.1.0/lib/node_modules/corepack/package.json":                               pkgJSON("corepack", "0.30.0"),
		".volta/tools/image/yarn/4.15.0/package.json":                                                     pkgJSON("@yarnpkg/cli-dist", "4.15.0"),
		".volta/tools/image/pnpm/10.32.1/package.json":                                                    pkgJSON("pnpm", "10.32.1"),
		".volta/tools/image/npm/12.0.2/package.json":                                                      pkgJSON("npm", "12.0.2"),
		".volta/tools/image/npm/12.0.2/node_modules/ms/package.json":                                      pkgJSON("ms", "2.1.3"),
	})
	brew := tree(t, map[string]string{"lib/node_modules/npm/package.json": pkgJSON("npm", "11.0.0")})
	work := tree(t, map[string]string{"package.json": pkgJSON("linked", "0.0.1")})
	link(t, work, filepath.Join(home, ".npm-global/lib/node_modules/linked"))

	env := Env{Home: home, BrewPrefixes: []string{brew}, VoltaHome: filepath.Join(home, ".volta"), NVMDir: filepath.Join(home, ".nvm")}
	r := Collect(env, []Collector{NPMGlobal{}})
	equal(t, summary(r), []string{"@npmcli/arborist@9.0.0", "@stripe/cli@1.2.3", "@yarnpkg/cli-dist@4.15.0", "corepack@0.30.0",
		"eslint@9.0.0", "ms@2.1.3", "npm@11.0.0", "npm@12.0.1", "npm@12.0.2", "pnpm@10.32.1", "tar@7.4.3", "vercel@50.1.0"})
	for _, p := range r.Packages {
		wantDirect := p.Name != "tar" && p.Name != "@npmcli/arborist" && p.Name != "ms"
		if p.Direct == nil || *p.Direct != wantDirect {
			t.Errorf("%s direct = %v, want %v", p.Name, p.Direct, wantDirect)
		}
	}
	managers := map[string]string{}
	for _, p := range r.Packages {
		managers[p.Name+"@"+p.Version] = p.Manager
	}
	if managers["eslint@9.0.0"] != "npm-prefix" || managers["corepack@0.30.0"] != "nvm" || managers["npm@11.0.0"] != "homebrew" {
		t.Errorf("managers: %v", managers)
	}
	if len(r.Rejected) != 2 {
		t.Errorf("rejected: %+v", r.Rejected)
	}
}

func TestRuntimes(t *testing.T) {
	home := tree(t, map[string]string{
		".volta/tools/image/node/22.22.2/":                              "",
		".volta/tools/image/node/26.15.0/":                              "",
		".nvm/versions/node/v20.11.1/":                                  "",
		".local/share/fnm/node-versions/v18.20.0/installation/":         "",
		".local/share/mise/installs/node/24.1.0/":                       "",
		".local/share/uv/python/cpython-3.12.11-macos-aarch64-none/":    "",
		".local/share/uv/python/.lock":                                  "",
		".pyenv/versions/3.11.9/":                                       "",
		".pyenv/versions/3.13;x/":                                       "",
		"go/pkg/mod/golang.org/toolchain@v0.0.1-go1.25.3.darwin-arm64/": "",
		"go/pkg/mod/golang.org/x/":                                      "",
		"sdk/go1.24.0/":                                                 "",
	})
	link(t, filepath.Join(home, ".local/share/mise/installs/node/24.1.0"), filepath.Join(home, ".local/share/mise/installs/node/lts"))
	env := Env{Home: home, VoltaHome: filepath.Join(home, ".volta"), NVMDir: filepath.Join(home, ".nvm")}
	r := Collect(env, []Collector{Runtimes{}})
	equal(t, summary(r), []string{"go@1.24.0", "go@1.25.3", "node@18.20.0", "node@20.11.1", "node@22.22.2",
		"node@24.1.0", "node@26.15.0", "python@3.11.9", "python@3.12.11"})
	if got := reasons(r); !strings.Contains(got["3.13;x"], "bad python version") || len(got) != 1 {
		t.Errorf("rejected: %v", got)
	}
}

func TestResolveWithin(t *testing.T) {
	root := tree(t, map[string]string{"Cellar/python/3.13/lib/site.py": "", "etc/": ""})
	other := tree(t, map[string]string{"secret": ""})
	link(t, filepath.Join(root, "Cellar/python/3.13/lib"), filepath.Join(root, "opt/python/lib"))
	link(t, filepath.Join(other, "secret"), filepath.Join(root, "etc/leak"))
	link(t, "../../..", filepath.Join(root, "etc/up"))
	if _, err := ResolveWithin(root, filepath.Join(root, "opt/python/lib/site.py")); err != nil {
		t.Errorf("inside link refused: %v", err)
	}
	for _, p := range []string{"etc/leak", "etc/up"} {
		if _, err := ResolveWithin(root, filepath.Join(root, p)); err == nil {
			t.Errorf("%s: link leaving the prefix accepted", p)
		}
	}
}

func TestCheckPath(t *testing.T) {
	for p, bad := range map[string]bool{
		"/Users/a/My Project ñ/package.json": false,
		"/tmp/a$(id)":                        true,
		"/tmp/a`id`":                         true,
		"/tmp/a\nb":                          true,
		"/tmp/\xff":                          true,
	} {
		if (CheckPath(p) != "") != bad {
			t.Errorf("CheckPath(%q) = %q", p, CheckPath(p))
		}
	}
}

// TestLiveMac prints what the collectors find on this machine, to compare by
// hand with `brew list --cask --versions`, /Applications and `volta list all`.
// HEEDGUARD_LIVE=1 go test ./internal/inventory -run TestLiveMac -v
func TestLiveMac(t *testing.T) {
	if os.Getenv("HEEDGUARD_LIVE") != "1" {
		t.Skip("set HEEDGUARD_LIVE=1 to run on this Mac")
	}
	env, err := DefaultEnv()
	if err != nil {
		t.Fatal(err)
	}
	r := Collect(env, Collectors())
	count := map[string]int{}
	for _, p := range r.Packages {
		count[p.Source]++
		if p.Source != "npm-global" || (p.Direct != nil && *p.Direct) {
			t.Logf("%-14s %-45s %-20s %s", p.Source, p.Name, p.Version, p.Manager+p.Kind)
		}
	}
	for _, x := range r.Rejected {
		t.Logf("REJECTED %s %s: %s", x.Source, x.Location, x.Reason)
	}
	t.Logf("counts %v, rejected %d, errors %v", count, len(r.Rejected), r.Errors)
}

func TestSystem(t *testing.T) {
	dir := t.TempDir()
	plist := func(name, ver string) string {
		p := filepath.Join(dir, name+".plist")
		os.WriteFile(p, []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>`+
			`<key>ProductName</key><string>`+name+`</string><key>ProductVersion</key><string>`+ver+`</string></dict></plist>`), 0o644)
		return p
	}
	for _, c := range []struct{ name, ver, want string }{
		{"macOS", "26.7.1", "26.7.1"},
		{"macOS", "15.8", "15.8"},
		{"macOS", "26.7.1; id", ""},
		{"macOS", "26", ""},
		{"iPhone OS", "26.7.1", ""},
	} {
		r := Collect(Env{SystemVersion: plist(c.name, c.ver)}, []Collector{System{}})
		got := ""
		if len(r.Packages) == 1 && r.Packages[0].Ecosystem == "macOS" && r.Packages[0].Name == "macOS" {
			got = r.Packages[0].Version
		}
		if got != c.want || (c.want == "") != (len(r.Rejected) == 1) {
			t.Errorf("%s %q: %q, rejected %v", c.name, c.ver, got, r.Rejected)
		}
	}
	if r := Collect(Env{SystemVersion: filepath.Join(dir, "none.plist")}, []Collector{System{}}); len(r.Packages)+len(r.Rejected)+len(r.Errors) != 0 {
		t.Errorf("missing file: %+v", r)
	}
	// Safari is checked as SOFA's Safari; another app as itself.
	saf := Package{Ecosystem: "macOS-app", Name: "com.apple.Safari", Version: "27.2"}
	if c := saf.Checked(); len(c) != 1 || c[0].Ecosystem != "Safari" || c[0].Name != "Safari" || c[0].Version != "27.2" {
		t.Errorf("Safari: %+v", c)
	}
	if c := (Package{Ecosystem: "macOS-app", Name: "com.apple.Music"}).Checked(); c[0].Ecosystem != "macOS-app" {
		t.Errorf("Music: %+v", c)
	}
}
