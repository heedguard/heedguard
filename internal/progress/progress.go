// Package progress publishes what a running scan, update or scheduled run
// is doing, so that the app can say it in its summary line.
// Part of a scan runs without the engine's write lock (reading the
// Mac and the servers), so progress has a lock of its own per process.
//
// Each process writes progress/<pid>.json atomically and holds an
// exclusive flock on progress/<pid>.lock for as long as it runs. A reader
// shows a file only while its lock is held: a process that dies releases
// it, so an abandoned file is never shown. The next run deletes it.
package progress

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
)

// Dir is the folder, inside the data folder, that holds the files.
const Dir = "progress"

var (
	mu  sync.Mutex
	cur *reporter
	// Now is the clock; a seam for the tests.
	Now = time.Now
)

type reporter struct {
	dir  string
	lock *os.File
	doc  contract.Progress
}

// Begin starts publishing for command in the data folder and returns the
// function that ends it. Progress is a courtesy: any failure leaves it
// off and the run goes on. A second Begin in the same process is ignored.
func Begin(data, command string) (end func()) {
	mu.Lock()
	defer mu.Unlock()
	if cur != nil {
		return func() {}
	}
	dir := filepath.Join(data, Dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}
	}
	removeAbandoned(dir)
	pid := os.Getpid()
	f := lockFile(filepath.Join(dir, strconv.Itoa(pid)+".lock"))
	if f == nil {
		return func() {}
	}
	now := Now().UTC()
	r := &reporter{dir: dir, lock: f, doc: contract.Progress{
		Header: contract.Header{Kind: contract.KindProgress, SchemaVersion: contract.Versions[contract.KindProgress]},
		PID:    pid, Command: command, Phase: "starting", StartedAt: now, PhaseAt: now,
	}}
	r.write()
	cur = r
	return func() {
		mu.Lock()
		defer mu.Unlock()
		if cur != r {
			return
		}
		os.Remove(r.json())
		os.Remove(r.lock.Name())
		r.lock.Close()
		cur = nil
	}
}

// Phase says what the run does now; source names the machine or the
// advisory source, and done and total count steps when there are several.
// Without Begin it does nothing.
func Phase(phase, source string, done, total int) {
	mu.Lock()
	defer mu.Unlock()
	if cur == nil {
		return
	}
	d := &cur.doc
	if d.Phase != phase || d.Source != source {
		d.PhaseAt = Now().UTC()
	}
	d.Phase, d.Source, d.Done, d.Total = phase, source, done, total
	cur.write()
}

// Step counts one more step of the current phase, for steps that run
// in parallel (the servers).
func Step() {
	mu.Lock()
	defer mu.Unlock()
	if cur == nil {
		return
	}
	cur.doc.Done++
	cur.write()
}

// lockFile creates and locks path. Another run cleaning up may delete the
// file between both steps, taking it for abandoned: then the lock is on a
// file nobody sees, so it tries again.
func lockFile(path string) *os.File {
	for range 3 {
		f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return nil
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			f.Close()
			return nil
		}
		a, err1 := f.Stat()
		b, err2 := os.Lstat(path)
		if err1 == nil && err2 == nil && os.SameFile(a, b) {
			return f
		}
		f.Close()
	}
	return nil
}

func (r *reporter) json() string {
	return filepath.Join(r.dir, strconv.Itoa(r.doc.PID)+".json")
}

// write replaces the file atomically: a reader sees the old one or the
// new one, never part of it.
func (r *reporter) write() {
	b, err := json.Marshal(r.doc)
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(r.dir, ".progress.tmp-*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Chmod(tmp.Name(), 0o600) != nil || os.Rename(tmp.Name(), r.json()) != nil {
		os.Remove(tmp.Name())
	}
}

// removeAbandoned deletes the files of processes that ended without
// cleaning up: those whose lock nobody holds, and stray temporary files.
func removeAbandoned(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".progress.tmp-") {
			// A writer renames its temporary file at once; one left is
			// from a process that died, or so new that losing it costs
			// one update of the summary line.
			if info, err := e.Info(); err == nil && Now().Sub(info.ModTime()) > time.Minute {
				os.Remove(filepath.Join(dir, name))
			}
			continue
		}
		id, ok := strings.CutSuffix(name, ".json")
		if !ok {
			id, ok = strings.CutSuffix(name, ".lock")
		}
		if !ok {
			continue
		}
		if held, err := Held(filepath.Join(dir, id+".lock")); err == nil && held {
			continue
		}
		os.Remove(filepath.Join(dir, id+".json"))
		os.Remove(filepath.Join(dir, id+".lock"))
	}
}

// Held reports whether a running process holds the lock file at path.
// A missing file is not held.
func Held(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if err == nil {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		return false, nil
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}
