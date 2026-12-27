package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
)

// A scan says which virtual environments run on a Python, and checking its
// finding again looks at them again.
func TestPythonEnvPins(t *testing.T) {
	st := newStore(t)
	writeLines(t, st.Paths.Cache, advisories.EOLPython, []advisories.Line{{Line: "3.8", Status: "end-of-life", End: "2024-10"}})
	home, _ := filepath.EvalSymlinks(t.TempDir())
	py := filepath.Join(home, ".pyenv/versions/3.8.1")
	venv := filepath.Join(home, "code/app/.venv")
	for _, d := range []string{py + "/bin", venv} {
		os.MkdirAll(d, 0o755)
	}
	cfg := filepath.Join(venv, "pyvenv.cfg")
	os.WriteFile(cfg, []byte("home = "+py+"/bin\n"), 0o644)

	env, now := inventory.Env{Home: home}, time.Now()
	db := func() *advisories.DB { return advisories.Open(st.Paths.Cache) }
	in := Collect(env, contract.Config{}, "mac", now)
	if _, err := Evaluate(st, db(), &in, Options{Run: "r", Now: now, Full: true}); err != nil {
		t.Fatal(err)
	}
	if err := Save(st.Paths.Cache, in); err != nil {
		t.Fatal(err)
	}
	doc, err := findings.Read(st)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(doc.Findings, func(f contract.Finding) bool { return f.Kind == "eol" })
	if i < 0 {
		t.Fatalf("no finding: %+v", in.Packages)
	}
	pins := func(in Input) []contract.Pin {
		t.Helper()
		for _, p := range in.Packages {
			if p.Path == py {
				return p.PinnedBy
			}
		}
		t.Fatal("no Python")
		return nil
	}
	if got := pins(in); len(got) != 1 || got[0].Kind != contract.PinPythonEnv || got[0].Path != venv {
		t.Fatalf("scan: %+v", got)
	}
	again := func() []contract.Pin {
		t.Helper()
		if _, _, err := Recheck(context.Background(), st, db(), env, contract.Config{}, []string{doc.Findings[i].ID}, time.Now, Options{Run: "r2"}); err != nil {
			t.Fatal(err)
		}
		in, err := Load(st.Paths.Cache)
		if err != nil {
			t.Fatal(err)
		}
		return pins(*in)
	}
	if got := again(); len(got) != 1 {
		t.Errorf("again: %+v", got)
	}
	os.Remove(cfg)
	pkg := filepath.Join(py, "lib/python3.8/site-packages/rich-14.0.0.dist-info")
	os.MkdirAll(pkg, 0o755)
	if got := again(); len(got) != 1 || got[0].Kind != contract.PinRuntimePackage || got[0].Name != "rich" {
		t.Errorf("a package: %+v", got)
	}
	os.Remove(pkg)
	if got := again(); len(got) != 0 {
		t.Errorf("environment gone: %+v", got)
	}
}
