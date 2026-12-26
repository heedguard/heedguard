package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/inventory"
)

// A runtime without support names no package of the inventory: the match
// after an update must still load it, or the finding would pass for resolved.
// Checking it again resolves it once the runtime is gone.
func TestEOLFindingAfterAnUpdateAndAgain(t *testing.T) {
	st := newStore(t)
	writeLines(t, st.Paths.Cache, advisories.EOLNode, []advisories.Line{
		{Line: "18", LTS: "2022-10-25", End: "2025-04-30"}, {Line: "24", LTS: "2025-10-28", End: "2028-04-30"}})
	nvm, _ := filepath.EvalSymlinks(t.TempDir())
	for _, v := range []string{"v18.1.0", "v24.3.0"} {
		bin := filepath.Join(nvm, "versions/node", v, "bin")
		os.MkdirAll(bin, 0o755)
		os.WriteFile(filepath.Join(bin, "node"), nil, 0o755)
	}
	env := inventory.Env{NVMDir: nvm}
	now := time.Now()
	db := func() *advisories.DB { return advisories.Open(st.Paths.Cache) }
	in := Collect(env, contract.Config{}, "mac", now)
	if _, err := Evaluate(st, db(), &in, Options{Run: "r", Now: now, Full: true}); err != nil {
		t.Fatal(err)
	}
	if err := Save(st.Paths.Cache, in); err != nil {
		t.Fatal(err)
	}
	eol := func() contract.Finding {
		t.Helper()
		doc, err := findings.Read(st)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range doc.Findings {
			if f.Kind == "eol" {
				return f
			}
		}
		t.Fatalf("no finding: %+v", in.Packages)
		return contract.Finding{}
	}
	f := eol()

	scope, err := ScopeFor(st, db(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	part, err := LoadScoped(st.Paths.Cache, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Evaluate(st, db(), part, Options{Run: "r", Now: now}); err != nil {
		t.Fatal(err)
	}
	if got := eol(); got.State != findings.Open {
		t.Errorf("after an update: %s %+v", got.State, got.Resolution)
	}

	again := func() {
		t.Helper()
		if _, _, err := Recheck(context.Background(), st, db(), env, contract.Config{}, []string{f.ID}, time.Now, Options{Run: "r"}); err != nil {
			t.Fatal(err)
		}
	}
	again()
	if got := eol(); got.State != findings.Open || got.ID != f.ID {
		t.Errorf("still installed: %+v", got)
	}
	os.RemoveAll(filepath.Join(nvm, "versions/node/v18.1.0"))
	again()
	if got := eol(); got.State != findings.Resolved {
		t.Errorf("uninstalled: %s", got.State)
	}
}
