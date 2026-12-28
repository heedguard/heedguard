package inventory

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/walk"
)

func TestGlobalsChanged(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	brew, home := filepath.Join(dir, "brew"), filepath.Join(dir, "home")
	env := Env{Home: home, BrewPrefixes: []string{brew}, AppDirs: []string{filepath.Join(dir, "Applications")},
		SitePackages: []string{filepath.Join(dir, "py/*/site-packages")}, GoBinDirs: []string{filepath.Join(home, "go/bin")},
		PipxHomes: []string{filepath.Join(home, "pipx")}, UVToolDir: filepath.Join(home, "uv"), CargoHome: filepath.Join(home, ".cargo"),
		PNPMHome: filepath.Join(home, "pnpm"), NVMDir: filepath.Join(home, ".nvm"), VoltaHome: filepath.Join(home, ".volta"),
		RubyRoots: []RubyRoot{{"chruby", filepath.Join(home, ".rubies/*")}}}
	write := func(rel string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Each one is created, written again and deleted.
	for file, root := range map[string]string{
		"brew/Cellar/jq/1.7/INSTALL_RECEIPT.json":                            "brew/Cellar",
		"brew/lib/node_modules/@scope/tool/package.json":                     "brew/lib/node_modules",
		"brew/lib/node_modules/tool/package.json":                            "brew/lib/node_modules",
		"Applications/Some.app/Contents/Info.plist":                          "Applications",
		"Applications/Folder/Some.app/Contents/Info.plist":                   "Applications",
		"home/go/bin/tool":                                                   "home/go/bin",
		"home/pipx/venvs/black/pipx_metadata.json":                           "home/pipx",
		"home/uv/ruff/uv-receipt.toml":                                       "home/uv",
		"home/.cargo/.crates2.json":                                          "home/.cargo/.crates2.json",
		"home/pnpm/global/5/package.json":                                    "home/pnpm/global",
		"home/.nvm/versions/node/v22.1.0/lib/node_modules/tool/package.json": "home/.nvm/versions",
		"home/.volta/tools/user/packages/tool.json":                          "home/.volta/tools",
		"home/.vscode/extensions/extensions.json":                            "home/.vscode/extensions",
	} {
		os.MkdirAll(filepath.Join(dir, "py/3.12"), 0o755)
		was := GlobalTimes(env)
		check := func(what string) {
			t.Helper()
			now := GlobalTimes(env)
			if got := GlobalsChanged(env, was, now); !slices.Contains(got, filepath.Join(dir, root)) {
				t.Errorf("%s %s: got %v", file, what, got)
			}
			was = now
			if got := GlobalsChanged(env, was, GlobalTimes(env)); len(got) != 0 {
				t.Errorf("%s %s: changed again: %v", file, what, got)
			}
			time.Sleep(10 * time.Millisecond)
		}
		write(file)
		check("created")
		write(file)
		check("written again")
		os.Remove(filepath.Join(dir, file))
		check("deleted")
	}
	was := GlobalTimes(env)
	write("py/3.12/site-packages/x-1.0.dist-info/METADATA")
	if got := GlobalsChanged(env, was, GlobalTimes(env)); !slices.Equal(got, []string{filepath.Join(dir, "py")}) {
		t.Errorf("site-packages: %v", got)
	}
}

// Everything looked at is under a folder that a reread accepts.
func TestGlobalTimesWithinGlobalDirs(t *testing.T) {
	env, err := DefaultEnv()
	if err != nil {
		t.Fatal(err)
	}
	dirs := GlobalDirs(env)
	for p := range GlobalTimes(env) {
		if !walk.Within(p, dirs) {
			t.Errorf("%s is under none of the global folders", p)
		}
	}
}
