package inventory

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/walk"
)

// within5s fails when f does not end: a file that never ends or blocks.
func within5s(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: still reading", what)
	}
}

// A package.json can name /dev/zero in "volta.extends", which filled the
// memory and ended the scan.
func TestVoltaExtendsDevice(t *testing.T) {
	p := filepath.Join(t.TempDir(), "package.json")
	if err := os.WriteFile(p, []byte(`{"volta":{"extends":"/dev/zero"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	within5s(t, "volta.extends", func() {
		if v, ok := projectNode(p); v != "" || ok {
			t.Errorf("version %q, known %v", v, ok)
		}
	})
}

// A requirements.txt can include a link to /dev/urandom, which never ends.
// The file's own packages still count.
func TestRequirementsIncludeDevice(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/urandom", filepath.Join(dir, "more.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "base.txt"), []byte("flask==2.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "requirements.txt")
	if err := os.WriteFile(p, []byte("requests==2.0.0\n-r base.txt\n-r more.txt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &Result{}
	within5s(t, "requirements include", func() { Lockfiles{Files: []walk.Candidate{{Path: p}}}.Collect(Env{}, r) })
	t.Log(r.Packages, r.Errors)
	names := map[string]bool{}
	for _, k := range r.Packages {
		names[k.Name] = true
	}
	if !names["requests"] {
		t.Errorf("requests lost: %+v, %v", r.Packages, r.Errors)
	}
}
