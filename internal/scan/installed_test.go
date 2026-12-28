package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/heedguard/heedguard/internal/contract"
)

// What each package manager leaves on disk, as npm 10 to 12, pnpm 10, Yarn 1
// and Bun 1.1 wrote it on 2026-12-28 for a package with a postinstall.
func TestInstallOf(t *testing.T) {
	const (
		name     = "@evil/pkg"
		plain    = `{"name":"@evil/pkg","version":"1.0.0"}`
		scripted = `{"name":"@evil/pkg","version":"1.0.0","scripts":{"postinstall":"true"}}`
		older    = `{"name":"@evil/pkg","version":"0.9.0","scripts":{"postinstall":"true"}}`
		marked   = `{"lockfileVersion":3,"packages":{"":{},"node_modules/a/node_modules/@evil/pkg":{"version":"1.0.0","hasInstallScript":true}}}`
		npm      = `{"lockfileVersion":3,"packages":{"":{},"node_modules/a/node_modules/@evil/pkg":{"version":"1.0.0"}}}`
		npmV1    = `{"lockfileVersion":1,"dependencies":{"@evil/pkg":{"version":"1.0.0"}}}`
		outside  = `{"lockfileVersion":3,"packages":{"node_modules/../../out/node_modules/@evil/pkg":{"version":"1.0.0"}}}`
		nested   = "node_modules/a/node_modules/@evil/pkg/package.json"
		top      = "node_modules/@evil/pkg/package.json"
		pnpm     = "node_modules/.pnpm/@evil+pkg@1.0.0_react@18.0.0/node_modules/@evil/pkg/package.json"
	)
	for what, c := range map[string]struct {
		lock  string
		files map[string]string
		want  string
	}{
		"npm, not installed":             {"package-lock.json", map[string]string{"": marked}, contract.InstallAbsent},
		"npm, installed with script":     {"package-lock.json", map[string]string{"": npm, nested: scripted}, contract.InstallScript},
		"npm, it took its script out":    {"package-lock.json", map[string]string{"": marked, nested: plain}, contract.InstallScript},
		"npm, installed without script":  {"package-lock.json", map[string]string{"": npm, nested: plain}, ""},
		"npm, another version installed": {"package-lock.json", map[string]string{"": marked, nested: older}, contract.InstallAbsent},
		"npm, a broken copy":             {"package-lock.json", map[string]string{"": marked, nested: "{"}, ""},
		"npm, elsewhere in node_modules": {"package-lock.json", map[string]string{"": marked, "node_modules/b/package.json": plain}, contract.InstallAbsent},
		"npm, a path out of the project": {"package-lock.json", map[string]string{"": outside, "node_modules/b/package.json": plain}, ""},
		"npm v1, not installed":          {"package-lock.json", map[string]string{"": npmV1}, contract.InstallAbsent},
		"npm v1, it may be nested":       {"package-lock.json", map[string]string{"": npmV1, "node_modules/b/package.json": plain}, ""},
		"npm v1, installed":              {"package-lock.json", map[string]string{"": npmV1, top: scripted}, contract.InstallScript},
		"pnpm, not installed":            {"pnpm-lock.yaml", map[string]string{"": ""}, contract.InstallAbsent},
		"pnpm, installed":                {"pnpm-lock.yaml", map[string]string{"": "", pnpm: scripted}, contract.InstallScript},
		"pnpm, script blocked":           {"pnpm-lock.yaml", map[string]string{"": "", pnpm: scripted, "node_modules/.modules.yaml": `{"ignoredBuilds":["@evil/pkg@1.0.0(react@18.0.0)"]}`}, ""},
		"pnpm, another one's blocked":    {"pnpm-lock.yaml", map[string]string{"": "", pnpm: scripted, "node_modules/.modules.yaml": "ignoredBuilds:\n  - '@evil/pkg@1.0.01'\n"}, contract.InstallScript},
		"pnpm, only another version":     {"pnpm-lock.yaml", map[string]string{"": "", "node_modules/.pnpm/@evil+pkg@1.0.01/node_modules/@evil/pkg/package.json": plain}, contract.InstallAbsent},
		"yarn, not installed":            {"yarn.lock", map[string]string{"": ""}, contract.InstallAbsent},
		"yarn, installed":                {"yarn.lock", map[string]string{"": "", top: scripted}, contract.InstallScript},
		"yarn, it may be nested":         {"yarn.lock", map[string]string{"": "", "node_modules/b/package.json": plain}, ""},
		"yarn, Plug'n'Play":              {"yarn.lock", map[string]string{"": "", ".pnp.cjs": ""}, ""},
		"bun, installed":                 {"bun.lock", map[string]string{"": "", top: scripted}, contract.InstallScript},
		"the lockfile is out of reach":   {"package-lock.json", nil, ""},
	} {
		dir := t.TempDir()
		for rel, body := range c.files {
			if rel == "" {
				rel = c.lock
			}
			f := filepath.Join(dir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		p := Package{Ecosystem: "npm", Name: name, Version: "1.0.0", Path: filepath.Join(dir, c.lock), Source: "npm-lockfile"}
		if got := installOf(&p); got != c.want {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
		p.Until = "2026-12-01"
		if got := installOf(&p); got != "" {
			t.Errorf("%s, no longer in the lockfile: %q", what, got)
		}
	}
}
