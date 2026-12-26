package progress

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/heedguard/heedguard/internal/contract"
)

func read(t *testing.T, dir string) contract.Progress {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, Dir, strconv.Itoa(os.Getpid())+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var p contract.Progress
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBeginPhaseEnd(t *testing.T) {
	dir := t.TempDir()
	Phase("inventory", "", 0, 0) // without Begin: nothing
	if _, err := os.Stat(filepath.Join(dir, Dir)); !os.IsNotExist(err) {
		t.Fatal("wrote without Begin")
	}
	end := Begin(dir, "scan")
	lock := filepath.Join(dir, Dir, strconv.Itoa(os.Getpid())+".lock")
	if held, err := Held(lock); err != nil || !held {
		t.Fatalf("lock not held: %v %v", held, err)
	}
	if p := read(t, dir); p.Kind != contract.KindProgress || p.Command != "scan" || p.Phase != "starting" || p.PID != os.Getpid() {
		t.Fatalf("start: %+v", p)
	}
	// A nested Begin (run calling update) changes nothing.
	Begin(dir, "update")()
	Phase("servers", "", 0, 3)
	Step()
	Step()
	if p := read(t, dir); p.Phase != "servers" || p.Done != 2 || p.Total != 3 {
		t.Fatalf("servers: %+v", p)
	}
	Phase("advisories", "npm", 1, 4)
	if p := read(t, dir); p.Command != "scan" || p.Phase != "advisories" || p.Source != "npm" || p.Done != 1 {
		t.Fatalf("advisories: %+v", p)
	}
	if fi, _ := os.Stat(filepath.Join(dir, Dir, strconv.Itoa(os.Getpid())+".json")); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	end()
	if left, _ := os.ReadDir(filepath.Join(dir, Dir)); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	if held, _ := Held(lock); held {
		t.Fatal("still held")
	}
}

// A process that died left its files: the lock is free, so readers ignore
// them and the next run deletes them. A live run's files stay.
func TestAbandonedFiles(t *testing.T) {
	dir := t.TempDir()
	pdir := filepath.Join(dir, Dir)
	os.MkdirAll(pdir, 0o700)
	for _, n := range []string{"99999.json", "99999.lock"} {
		os.WriteFile(filepath.Join(pdir, n), []byte(`{}`), 0o600)
	}
	live, err := os.OpenFile(filepath.Join(pdir, "88888.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	if held, _ := Held(live.Name()); held {
		t.Fatal("held before flock")
	}
	lockFD(t, live)
	os.WriteFile(filepath.Join(pdir, "88888.json"), []byte(`{}`), 0o600)
	if held, _ := Held(filepath.Join(pdir, "99999.lock")); held {
		t.Fatal("abandoned reads as held")
	}
	end := Begin(dir, "scan")
	defer end()
	for n, want := range map[string]bool{"99999.json": false, "99999.lock": false, "88888.json": true, "88888.lock": true} {
		if _, err := os.Stat(filepath.Join(pdir, n)); (err == nil) != want {
			t.Errorf("%s present = %v, want %v", n, err == nil, want)
		}
	}
	if held, err := Held(filepath.Join(pdir, "missing.lock")); held || err != nil {
		t.Errorf("missing: %v %v", held, err)
	}
}
