package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
)

// The robustness tests run this test binary again as a child process, so that
// it can be killed mid-write or hold the lock from another process.
func TestMain(m *testing.M) {
	switch os.Getenv("HG_STORE_CHILD") {
	case "":
		os.Exit(m.Run())
	case "writer":
		childWriter(os.Getenv("HG_STORE_DIR"))
	case "counter":
		n, _ := strconv.Atoi(os.Getenv("HG_STORE_N"))
		childCounter(os.Getenv("HG_STORE_DIR"), n)
	case "holder":
		childHolder(os.Getenv("HG_STORE_DIR"))
	}
	os.Exit(0)
}

func paths(dir string) Paths {
	return Paths{Data: filepath.Join(dir, "data"), Config: filepath.Join(dir, "data"), Cache: filepath.Join(dir, "cache")}
}

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(paths(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func child(t *testing.T, role, dir string, env ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), append(env, "HG_STORE_CHILD="+role, "HG_STORE_DIR="+dir)...)
	cmd.Stderr = os.Stderr
	return cmd
}

type doc struct {
	contract.Header
	Seq     int    `json:"seq"`
	Padding string `json:"padding"`
}

// childWriter rewrites findings.json forever with growing sequence numbers
// and a large body, so a kill lands mid-write most of the time.
func childWriter(dir string) {
	s, err := New(paths(dir))
	if err != nil {
		panic(err)
	}
	if err := s.Lock(); err != nil {
		panic(err)
	}
	pad := strings.Repeat("x", 4<<20)
	for i := 1; ; i++ {
		if err := s.WriteJSON(FindingsFile, doc{contract.Header{Kind: "findings", SchemaVersion: 1}, i, pad}); err != nil {
			panic(err)
		}
	}
}

// childCounter increments a counter in state.json n times, each under the lock.
func childCounter(dir string, n int) {
	s, err := New(paths(dir))
	if err != nil {
		panic(err)
	}
	for i := 0; i < n; i++ {
		if err := s.Lock(); err != nil {
			panic(err)
		}
		var d doc
		if err := s.ReadJSON(StateFile, "state", &d); err != nil && !errors.Is(err, os.ErrNotExist) {
			panic(err)
		}
		d.Header = contract.Header{Kind: "state", SchemaVersion: 1}
		d.Seq++
		if err := s.WriteJSON(StateFile, d); err != nil {
			panic(err)
		}
		if err := s.Unlock(); err != nil {
			panic(err)
		}
	}
}

// childHolder takes the lock, says so on stdout and keeps it until killed.
func childHolder(dir string) {
	s, err := New(paths(dir))
	if err != nil {
		panic(err)
	}
	if err := s.Lock(); err != nil {
		panic(err)
	}
	fmt.Println("locked")
	time.Sleep(time.Minute)
}

func TestKilledMidWriteLeavesAWholeFile(t *testing.T) {
	dir := t.TempDir()
	last, cut, rounds := 0, 0, 0
	// Where a kill lands is luck: 8 rounds, and more until one is mid-write.
	for round := 0; round < 8 || (cut == 0 && round < 80); round++ {
		rounds++
		cmd := child(t, "writer", dir)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Duration(40+round*17%150) * time.Millisecond)
		cmd.Process.Signal(syscall.SIGKILL)
		cmd.Wait()
		if tmp, _ := filepath.Glob(filepath.Join(paths(dir).Data, ".*.tmp-*")); len(tmp) > 0 {
			cut++
		}

		s, err := New(paths(dir))
		if err != nil {
			t.Fatal(err)
		}
		var d doc
		err = s.ReadJSON(FindingsFile, "findings", &d)
		if errors.Is(err, os.ErrNotExist) && last == 0 {
			continue // killed before the first rename
		}
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if d.Seq < 1 || len(d.Padding) != 4<<20 {
			t.Fatalf("round %d: partial document (seq %d, %d bytes of padding)", round, d.Seq, len(d.Padding))
		}
		last = d.Seq
	}
	if last == 0 {
		t.Fatal("the writer never finished a write")
	}
	if cut == 0 {
		t.Fatal("no kill landed mid-write: the test proves nothing")
	}
	t.Logf("last sequence %d; %d of %d kills landed mid-write", last, cut, rounds)
	s, _ := New(paths(dir))
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	if left, _ := filepath.Glob(filepath.Join(s.Paths.Data, ".*.tmp-*")); len(left) > 0 {
		t.Fatalf("temporary files left after taking the lock: %v", left)
	}
}

func TestConcurrentWritersAreSerialized(t *testing.T) {
	dir := t.TempDir()
	const n = 40
	a := child(t, "counter", dir, "HG_STORE_N="+strconv.Itoa(n))
	b := child(t, "counter", dir, "HG_STORE_N="+strconv.Itoa(n))
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	if err := b.Start(); err != nil {
		t.Fatal(err)
	}
	if err := a.Wait(); err != nil {
		t.Fatal(err)
	}
	if err := b.Wait(); err != nil {
		t.Fatal(err)
	}
	s, _ := New(paths(dir))
	var d doc
	if err := s.ReadJSON(StateFile, "state", &d); err != nil {
		t.Fatal(err)
	}
	if d.Seq != 2*n {
		t.Fatalf("counter %d, want %d: a write was lost", d.Seq, 2*n)
	}
}

func TestLockTimesOutAndIsReleasedWhenTheHolderDies(t *testing.T) {
	dir := t.TempDir()
	cmd := child(t, "holder", dir)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := out.Read(buf); err != nil || string(buf) != "locked\n" {
		t.Fatalf("holder: %q %v", buf, err)
	}
	s, _ := New(paths(dir))
	s.LockTimeout = 200 * time.Millisecond
	if err := s.Lock(); !errors.Is(err, ErrBusy) {
		t.Fatalf("Lock = %v, want ErrBusy", err)
	}
	cmd.Process.Signal(syscall.SIGKILL)
	cmd.Wait()
	s.LockTimeout = 2 * time.Second
	if err := s.Lock(); err != nil {
		t.Fatalf("after the holder died: %v", err)
	}
	s.Unlock()
}

func TestWritesNeedTheLock(t *testing.T) {
	s := newStore(t)
	if err := s.WriteJSON(FindingsFile, map[string]int{}); !errors.Is(err, ErrNotLocked) {
		t.Fatalf("WriteJSON = %v", err)
	}
	if err := s.AppendActivity("2026-12-11", map[string]int{}); !errors.Is(err, ErrNotLocked) {
		t.Fatalf("AppendActivity = %v", err)
	}
	if _, err := s.Migrate(StateFile, "state"); !errors.Is(err, ErrNotLocked) {
		t.Fatalf("Migrate = %v", err)
	}
}

func TestWrittenFilesAreOnlyForTheUser(t *testing.T) {
	s := newStore(t)
	s.Lock()
	defer s.Unlock()
	if err := s.WriteJSON(DecisionsFile, contract.Header{Kind: "decisions", SchemaVersion: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.AppendActivity("2026-12-11", contract.Header{Kind: "activity", SchemaVersion: 1}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(s.Paths.Data, DecisionsFile), filepath.Join(s.Paths.Data, ActivityDir, "2026-12-11.jsonl")} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %04o", p, fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(s.Paths.Data)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestReadRefusals(t *testing.T) {
	s := newStore(t)
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(s.Paths.Data, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var v map[string]any

	write(StateFile, `{"kind":"state","schema_version":7}`)
	if err := s.ReadJSON(StateFile, "state", &v); !errors.Is(err, ErrNewer) {
		t.Errorf("newer version: %v", err)
	}
	write(StateFile, `{"kind":"decisions","schema_version":1}`)
	if err := s.ReadJSON(StateFile, "state", &v); err == nil {
		t.Error("wrong kind accepted")
	}
	write(StateFile, `{"kind":"state","schema_version":1,"x":"`+strings.Repeat("a", contract.MaxSmallFile)+`"}`)
	if err := s.ReadJSON(StateFile, "state", &v); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
	os.Remove(filepath.Join(s.Paths.Data, StateFile))
	target := filepath.Join(t.TempDir(), "elsewhere.json")
	os.WriteFile(target, []byte(`{"kind":"state","schema_version":1}`), 0o600)
	os.Symlink(target, filepath.Join(s.Paths.Data, StateFile))
	if err := s.ReadJSON(StateFile, "state", &v); err == nil {
		t.Error("followed a symbolic link")
	}
	if err := s.ReadJSON(FindingsFile, "findings", &v); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing file: %v", err)
	}
}

func TestMigrate(t *testing.T) {
	s := newStore(t)
	s.Versions = map[string]int{"state": 3}
	s.Migrations = []Migration{
		{Kind: "state", From: 1, Run: func(b []byte) ([]byte, error) {
			return []byte(strings.Replace(string(b), `"schema_version":1,"old":`, `"schema_version":2,"mid":`, 1)), nil
		}},
		{Kind: "state", From: 2, Run: func(b []byte) ([]byte, error) {
			return []byte(strings.Replace(string(b), `"schema_version":2,"mid":`, `"schema_version":3,"new":`, 1)), nil
		}},
	}
	s.Lock()
	defer s.Unlock()
	if ok, err := s.Migrate(StateFile, "state"); ok || err != nil {
		t.Fatalf("missing file: %v %v", ok, err)
	}
	old := `{"kind":"state","schema_version":1,"old":42}`
	os.WriteFile(filepath.Join(s.Paths.Data, StateFile), []byte(old), 0o600)
	if ok, err := s.Migrate(StateFile, "state"); !ok || err != nil {
		t.Fatalf("Migrate = %v %v", ok, err)
	}
	var got map[string]any
	if err := s.ReadJSON(StateFile, "state", &got); err != nil {
		t.Fatal(err)
	}
	if got["new"] != 42.0 {
		t.Fatalf("migrated to %v", got)
	}
	bak, err := os.ReadFile(filepath.Join(s.Paths.Data, StateFile+".v1.bak"))
	if err != nil || string(bak) != old {
		t.Fatalf("backup %q %v", bak, err)
	}
	if ok, err := s.Migrate(StateFile, "state"); ok || err != nil {
		t.Fatalf("second Migrate = %v %v", ok, err)
	}

	newer := `{"kind":"state","schema_version":9}`
	os.WriteFile(filepath.Join(s.Paths.Data, StateFile), []byte(newer), 0o600)
	if _, err := s.Migrate(StateFile, "state"); !errors.Is(err, ErrNewer) {
		t.Fatalf("newer: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(s.Paths.Data, StateFile)); string(b) != newer {
		t.Fatal("a newer file was touched")
	}
	os.WriteFile(filepath.Join(s.Paths.Data, StateFile), []byte(`{"kind":"state","schema_version":2,"mid":1}`), 0o600)
	s.Migrations = s.Migrations[:1]
	if _, err := s.Migrate(StateFile, "state"); err == nil || !strings.Contains(err.Error(), "no migration") {
		t.Fatalf("missing migration: %v", err)
	}
}

func TestActivityLogSkipsACutLastLine(t *testing.T) {
	s := newStore(t)
	s.Lock()
	defer s.Unlock()
	for i := 0; i < 3; i++ {
		if err := s.AppendActivity("2026-12-11", map[string]any{"kind": "activity", "schema_version": 1, "n": i}); err != nil {
			t.Fatal(err)
		}
	}
	f, _ := os.OpenFile(filepath.Join(s.Paths.Data, ActivityDir, "2026-12-11.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"kind":"activity","sche`)
	f.Close()
	lines, err := s.ReadActivity("2026-12-11")
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 3 {
		t.Fatalf("%d lines", len(lines))
	}
	for _, l := range lines {
		if !json.Valid(l) {
			t.Fatalf("invalid line %q", l)
		}
	}
	if err := s.AppendActivity("../escape", map[string]int{}); err == nil {
		t.Fatal("accepted a day that is not a date")
	}
}

func TestCheckPermissions(t *testing.T) {
	s := newStore(t)
	os.Chmod(s.Paths.Data, 0o755)
	loose := filepath.Join(s.Paths.Data, DecisionsFile)
	os.WriteFile(loose, []byte("{}"), 0o644)
	os.Symlink("/etc/hosts", filepath.Join(s.Paths.Data, StateFile))
	issues, err := s.CheckPermissions()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]PermissionIssue{}
	for _, i := range issues {
		got[filepath.Base(i.Path)] = i
	}
	if i := got["data"]; !i.Fixed || i.Issue != "mode 0755 tightened to 0700" {
		t.Errorf("folder: %+v", i)
	}
	if i := got[DecisionsFile]; !i.Fixed || i.Issue != "mode 0644 tightened to 0600" {
		t.Errorf("decisions: %+v", i)
	}
	if i := got[StateFile]; i.Fixed || i.Issue != "symbolic link" {
		t.Errorf("link: %+v", i)
	}
	if fi, _ := os.Stat(loose); fi.Mode().Perm() != 0o600 {
		t.Errorf("decisions still %04o", fi.Mode().Perm())
	}
	if again, _ := s.CheckPermissions(); len(again) != 1 {
		t.Errorf("second check: %+v", again)
	}
}

func TestSHA256TracksDecisions(t *testing.T) {
	s := newStore(t)
	if h, err := s.SHA256(DecisionsFile); h != "" || err != nil {
		t.Fatalf("missing file: %q %v", h, err)
	}
	s.Lock()
	defer s.Unlock()
	s.WriteJSON(DecisionsFile, contract.Header{Kind: "decisions", SchemaVersion: 1})
	h1, _ := s.SHA256(DecisionsFile)
	os.WriteFile(filepath.Join(s.Paths.Data, DecisionsFile), []byte(`{"kind":"decisions","schema_version":1,"decisions":[]}`), 0o600)
	h2, _ := s.SHA256(DecisionsFile)
	if h1 == "" || h1 == h2 {
		t.Fatalf("hashes %q %q", h1, h2)
	}
}

func TestDefaultPaths(t *testing.T) {
	p, err := DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	for _, d := range []string{p.Data, p.Config, p.Cache} {
		if !strings.HasPrefix(d, home) {
			t.Errorf("%s outside the home folder", d)
		}
	}
}

func TestActivityRedactsSecrets(t *testing.T) {
	s := newStore(t)
	s.Lock()
	defer s.Unlock()
	secret := "ghp_" + strings.Repeat("Ab3", 12)
	if err := s.AppendActivity("2026-12-11", map[string]any{"kind": "activity", "schema_version": 1, "message": "clone failed with " + secret}); err != nil {
		t.Fatal(err)
	}
	lines, _ := s.ReadActivity("2026-12-11")
	if len(lines) != 1 || strings.Contains(string(lines[0]), secret) || !strings.Contains(string(lines[0]), "[redacted]") || !json.Valid(lines[0]) {
		t.Fatalf("line %s", lines)
	}
}

func TestActivityRetention(t *testing.T) {
	s := newStore(t)
	s.Lock()
	defer s.Unlock()
	dir := filepath.Join(s.Paths.Data, ActivityDir)
	write := func(day string, size int) {
		if err := os.WriteFile(filepath.Join(dir, day+".jsonl"), make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("2026-09-11", 10) // 91 days before 2026-12-11
	write("2026-09-12", 10) // 90 days: kept
	write("2026-12-10", 10)
	os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o600)
	// The first line of a new day applies the retention.
	if err := s.AppendActivity("2026-12-11", map[string]int{"n": 1}); err != nil {
		t.Fatal(err)
	}
	days, _ := s.ActivityDays()
	if strings.Join(days, " ") != "2026-09-12 2026-12-10 2026-12-11" {
		t.Fatalf("by age: %v", days)
	}
	// Over the size cap the oldest go first, never today's.
	write("2026-12-01", ActivityMaxBytes-100)
	write("2026-12-12", 200)
	if err := s.PruneActivity("2026-12-12"); err != nil {
		t.Fatal(err)
	}
	days, _ = s.ActivityDays()
	if strings.Join(days, " ") != "2026-12-10 2026-12-11 2026-12-12" {
		t.Fatalf("by size: %v", days)
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Error("a file that is not a day was deleted")
	}
}
