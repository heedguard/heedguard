package scan

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/inventory"
)

// What is seen and not read is said, with how much there is.
func TestSeenAndNotRead(t *testing.T) {
	home := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		p := filepath.Join(home, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	collect := func() map[string]contract.NotVerifiable {
		in := Collect(inventory.Env{Home: home, PNPMHome: filepath.Join(home, "Library/pnpm")}, contract.Config{}, "mac", time.Now())
		out := map[string]contract.NotVerifiable{}
		for _, nv := range in.NotVerif {
			if _, ok := out[nv.Check]; ok {
				t.Errorf("%s twice", nv.Check)
			}
			out[nv.Check] = nv
		}
		return out
	}
	want := func(got map[string]contract.NotVerifiable, check, why, detail string) {
		t.Helper()
		nv := got[check]
		if nv.Machine != Local || nv.Reason != why || nv.Detail != detail || len(nv.DetailReasons) != 1 {
			t.Errorf("%s: %+v, want %s, %s", check, nv, why, detail)
		}
	}

	// Pinned, a comment, an option, a hash and a package from git.
	write("a/requirements.txt", "# x\n--index-url https://pypi.org/simple\nflask==3.0.0 \\\n    --hash=sha256:aa\nsix===1.16.0\nx @ git+https://github.com/x/x\n")
	if got := collect(); len(got) != 0 {
		t.Errorf("everything is read: %+v", got)
	}

	write("b/requirements.txt", "flask\nsix==1.16.0\nnumpy>=1,<2\n")
	write("b/deno.lock", `{"version": "5", "npm": {"zod@4.0.0": {}}}`)
	got := collect()
	want(got, "lockfile:requirements", "no_lockfile", "1 file")
	want(got, "lockfile:deno", "unsupported", "1 file")

	write("c/requirements-dev.txt", "pytest==8.*\n")
	write("c/deno.lock", `{"version": "3"}`)
	write("Library/pnpm/global/5/package.json", `{"dependencies": {"is-odd": "3.0.0"}}`)
	got = collect()
	want(got, "lockfile:requirements", "no_lockfile", "2 files")
	want(got, "lockfile:deno", "unsupported", "2 files")
	want(got, "global:pnpm", "unsupported", "1 packages")
	if len(got) != 3 {
		t.Errorf("%+v", got)
	}
}
