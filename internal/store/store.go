// Package store reads and writes the engine's files with the rules of
// docs/file-formats.md: one lock for every writer, atomic replacement of
// whole files, appends to the activity log, permissions only for the user,
// size limits and header checks before parsing, and migrations of older
// schema versions.
//
// It knows paths and bytes, not meaning: what goes in each file belongs to
// the packages that produce it.
package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/redact"
)

// File names inside the data folder.
const (
	ConfigFile    = "config.json"
	FindingsFile  = "findings.json"
	DecisionsFile = "decisions.json"
	StateFile     = "state.json"
	HistoryFile   = "history.jsonl.gz"
	ActivityDir   = "activity"
	lockFile      = "lock"
)

// Errors callers turn into exit code 3.
var (
	ErrBusy      = errors.New("another HeedGuard run holds the lock")
	ErrNewer     = errors.New("written by a newer version of HeedGuard")
	ErrTooLarge  = errors.New("file over the size limit")
	ErrNotLocked = errors.New("write without holding the lock")
)

// Paths are the folders the engine uses.
type Paths struct {
	Data   string // findings, decisions, state, activity log, lock
	Config string // config.json; the same as Data on macOS
	Cache  string // advisory store, internal to the engine
}

// DefaultPaths returns the folders for the running user.
func DefaultPaths() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return Paths{}, err
	}
	if runtime.GOOS == "darwin" {
		data := filepath.Join(home, "Library", "Application Support", "HeedGuard")
		return Paths{Data: data, Config: data, Cache: filepath.Join(home, "Library", "Caches", "HeedGuard")}, nil
	}
	xdg := func(env, fallback string) string {
		if v := os.Getenv(env); filepath.IsAbs(v) {
			return filepath.Join(v, "heedguard")
		}
		return filepath.Join(home, fallback, "heedguard")
	}
	return Paths{
		Data:   xdg("XDG_STATE_HOME", filepath.Join(".local", "state")),
		Config: xdg("XDG_CONFIG_HOME", ".config"),
		Cache:  xdg("XDG_CACHE_HOME", ".cache"),
	}, nil
}

// Migration turns a document of version From into version From+1.
type Migration struct {
	Kind string
	From int
	Run  func([]byte) ([]byte, error)
}

// DefaultMigrations are the migrations every new store knows. The package
// that owns a kind registers its own in init, since this one cannot import
// it.
var DefaultMigrations []Migration

// Store gives access to the files under Paths.
type Store struct {
	Paths       Paths
	LockTimeout time.Duration
	Migrations  []Migration
	Versions    map[string]int // current version per kind; contract.Versions by default

	lock *os.File
}

// New returns a store for p, creating its folders with mode 0700.
func New(p Paths) (*Store, error) {
	for _, dir := range []string{p.Data, p.Config, p.Cache, filepath.Join(p.Data, ActivityDir)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	return &Store{Paths: p, LockTimeout: 30 * time.Second, Versions: contract.Versions, Migrations: slices.Clone(DefaultMigrations)}, nil
}

func (s *Store) path(name string) string {
	if name == ConfigFile {
		return filepath.Join(s.Paths.Config, name)
	}
	return filepath.Join(s.Paths.Data, name)
}

// Lock takes the single writer lock, waiting up to LockTimeout. It returns
// ErrBusy when another process keeps it longer.
func (s *Store) Lock() error {
	if s.lock != nil {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(s.Paths.Data, lockFile), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(s.LockTimeout)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			s.lock = f
			s.removeStaleTemps()
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			f.Close()
			return err
		}
		if time.Now().After(deadline) {
			f.Close()
			return ErrBusy
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// removeStaleTemps deletes temporary files left by a writer that died
// mid-write. With the lock held, no other writer can own one.
func (s *Store) removeStaleTemps() {
	for _, dir := range []string{s.Paths.Data, s.Paths.Config} {
		matches, _ := filepath.Glob(filepath.Join(dir, ".*.tmp-*"))
		for _, m := range matches {
			os.Remove(m)
		}
	}
}

// Unlock releases the lock. Closing the descriptor releases it too, so a
// process that dies never leaves it held.
func (s *Store) Unlock() error {
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

// WriteJSON replaces name with v, atomically: temporary file in the same
// folder, fsync, rename, fsync of the folder. It needs the lock.
func (s *Store) WriteJSON(name string, v any) error {
	if s.lock == nil {
		return ErrNotLocked
	}
	return replaceFile(s.path(name), func(w io.Writer) error { return encodeJSON(w, v) })
}

// encodeJSON writes what json.MarshalIndent gives, and a newline, without
// holding the text in memory: findings.json takes megabytes, and
// MarshalIndent builds it twice.
func encodeJSON(w io.Writer, v any) error {
	if err := jsonv2.MarshalWrite(w, v, json.DefaultOptionsV1(), jsontext.WithIndent("  ")); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// WriteFile is WriteJSON for bytes already encoded.
func (s *Store) WriteFile(name string, data []byte) error {
	if s.lock == nil {
		return ErrNotLocked
	}
	return writeAtomic(s.path(name), data)
}

// WriteAtomic replaces path with data the same way, for files outside the
// contract (the advisory cache). The caller must hold the lock.
func WriteAtomic(path string, data []byte) error { return writeAtomic(path, data) }

func writeAtomic(path string, data []byte) error {
	return replaceFile(path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// replaceFile writes a new file next to path and renames it over path once
// it is whole and on disk. When write fails, path stays as it was.
func replaceFile(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op after the rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := write(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ReadFile reads name without following links and refusing anything over
// limit. A missing file returns an error that matches fs.ErrNotExist.
func (s *Store) ReadFile(name string, limit int64) ([]byte, error) {
	return readLimited(s.path(name), limit)
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: %w (%d bytes)", filepath.Base(path), ErrTooLarge, limit)
	}
	return data, nil
}

// ReadJSON reads name, checks it is a kind document this build reads and
// decodes it into v. Older versions must have been migrated first (Migrate).
func (s *Store) ReadJSON(name, kind string, v any) error {
	data, err := s.ReadFile(name, limitFor(name))
	if err != nil {
		return err
	}
	if err := s.checkHeader(data, kind); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return json.Unmarshal(data, v)
}

func limitFor(name string) int64 {
	if name == FindingsFile {
		return contract.MaxLargeFile
	}
	return contract.MaxSmallFile
}

func (s *Store) checkHeader(data []byte, kind string) error {
	var h contract.Header
	if err := json.Unmarshal(data, &h); err != nil {
		return err
	}
	if h.Kind != kind {
		return fmt.Errorf("expected a %q document, found %q", kind, h.Kind)
	}
	if h.SchemaVersion > s.Versions[kind] {
		return fmt.Errorf("%s version %d: %w", kind, h.SchemaVersion, ErrNewer)
	}
	if h.SchemaVersion != s.Versions[kind] {
		return fmt.Errorf("%s version %d needs migrating to %d", kind, h.SchemaVersion, s.Versions[kind])
	}
	return nil
}

// Migrate brings name up to the current version of kind, keeping the old file
// once as <name>.v<N>.bak. A missing file is not an error. A newer version
// returns ErrNewer and touches nothing. It needs the lock.
func (s *Store) Migrate(name, kind string) (migrated bool, err error) {
	if s.lock == nil {
		return false, ErrNotLocked
	}
	data, err := s.ReadFile(name, limitFor(name))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var h contract.Header
	if err := json.Unmarshal(data, &h); err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}
	if h.Kind != kind {
		return false, fmt.Errorf("%s: expected a %q document, found %q", name, kind, h.Kind)
	}
	current := s.Versions[kind]
	switch {
	case h.SchemaVersion > current:
		return false, fmt.Errorf("%s: %s version %d: %w", name, kind, h.SchemaVersion, ErrNewer)
	case h.SchemaVersion == current:
		return false, nil
	case h.SchemaVersion < 1:
		return false, fmt.Errorf("%s: schema_version %d", name, h.SchemaVersion)
	}
	original, from := data, h.SchemaVersion
	for v := from; v < current; v++ {
		m := s.migration(kind, v)
		if m == nil {
			return false, fmt.Errorf("%s: no migration from %s version %d", name, kind, v)
		}
		if data, err = m.Run(data); err != nil {
			return false, fmt.Errorf("%s: migrating from version %d: %w", name, v, err)
		}
	}
	if err := s.checkHeader(data, kind); err != nil {
		return false, fmt.Errorf("%s: after migrating: %w", name, err)
	}
	bak := s.path(name) + ".v" + strconv.Itoa(from) + ".bak"
	if _, err := os.Lstat(bak); errors.Is(err, os.ErrNotExist) {
		if err := writeAtomic(bak, original); err != nil {
			return false, err
		}
	}
	return true, writeAtomic(s.path(name), data)
}

func (s *Store) migration(kind string, from int) *Migration {
	for i := range s.Migrations {
		if s.Migrations[i].Kind == kind && s.Migrations[i].From == from {
			return &s.Migrations[i]
		}
	}
	return nil
}

// Retention of the activity log.
const (
	ActivityKeepDays = 90
	ActivityMaxBytes = 50 << 20
)

// AppendActivity appends one line to the activity log of day (local date,
// YYYY-MM-DD): one write, then fsync. It needs the lock. Values shaped like
// a secret are replaced first (internal/redact), and the first line of a
// day applies the retention.
func (s *Store) AppendActivity(day string, line any) error {
	if s.lock == nil {
		return ErrNotLocked
	}
	if _, err := time.Parse("2006-01-02", day); err != nil {
		return fmt.Errorf("activity day %q: %w", day, err)
	}
	data, err := json.Marshal(line)
	if err != nil {
		return err
	}
	data = redact.Bytes(data)
	if bytes.IndexByte(data, '\n') >= 0 || len(data)+1 > contract.MaxLogLine {
		return fmt.Errorf("activity line of %d bytes", len(data))
	}
	path := filepath.Join(s.Paths.Data, ActivityDir, day+".jsonl")
	_, statErr := os.Lstat(path)
	if errors.Is(statErr, os.ErrNotExist) {
		// A new day: the moment to apply the retention, once a day.
		if err := s.PruneActivity(day); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ActivityDays returns the days that have a log file, oldest first.
func (s *Store) ActivityDays() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(s.Paths.Data, ActivityDir))
	if err != nil {
		return nil, err
	}
	var days []string
	for _, e := range entries {
		day, ok := strings.CutSuffix(e.Name(), ".jsonl")
		if !ok || !e.Type().IsRegular() {
			continue
		}
		if _, err := time.Parse("2006-01-02", day); err == nil {
			days = append(days, day)
		}
	}
	sort.Strings(days)
	return days, nil
}

// PruneActivity deletes the log files more than ActivityKeepDays before
// today, then the oldest ones while the folder holds more than
// ActivityMaxBytes. Today's file is never deleted. It needs the lock.
func (s *Store) PruneActivity(today string) error {
	if s.lock == nil {
		return ErrNotLocked
	}
	t, err := time.Parse("2006-01-02", today)
	if err != nil {
		return fmt.Errorf("activity day %q: %w", today, err)
	}
	cutoff := t.AddDate(0, 0, -ActivityKeepDays).Format("2006-01-02")
	days, err := s.ActivityDays()
	if err != nil {
		return err
	}
	dir := filepath.Join(s.Paths.Data, ActivityDir)
	var total int64
	sizes := map[string]int64{}
	var kept []string
	for _, d := range days {
		p := filepath.Join(dir, d+".jsonl")
		if d < cutoff {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if fi, err := os.Lstat(p); err == nil {
			sizes[d] = fi.Size()
			total += fi.Size()
		}
		kept = append(kept, d)
	}
	for _, d := range kept {
		if total <= ActivityMaxBytes || d >= today {
			break
		}
		if err := os.Remove(filepath.Join(dir, d+".jsonl")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		total -= sizes[d]
	}
	return nil
}

// ReadActivity returns the complete lines of the activity log of day. A last
// line without its newline is a write that was cut, and is skipped.
func (s *Store) ReadActivity(day string) ([][]byte, error) {
	data, err := readLimited(filepath.Join(s.Paths.Data, ActivityDir, day+".jsonl"), 64<<20)
	if err != nil {
		return nil, err
	}
	var lines [][]byte
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			break
		}
		if i > 0 {
			lines = append(lines, data[:i])
		}
		data = data[i+1:]
	}
	return lines, nil
}

// SHA256 returns the hex SHA-256 of name, or "" when it does not exist. The
// engine stores the one of decisions.json in state.json after writing it, and
// compares it on start (docs/file-formats.md, "Changes outside the engine").
func (s *Store) SHA256(name string) (string, error) {
	data, err := s.ReadFile(name, limitFor(name))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// Finding of the permission check.
type PermissionIssue struct {
	Path  string
	Issue string // "mode 0644 tightened to 0600", "owned by uid 0", "symbolic link"
	Fixed bool
}

// CheckPermissions makes the data folders 0700 and every file in them 0600.
// It cannot fix a file owned by someone else or a symbolic link where a file
// should be: those are reported unfixed, and the caller logs them.
func (s *Store) CheckPermissions() ([]PermissionIssue, error) {
	uid := os.Getuid()
	var out []PermissionIssue
	dirs := []string{s.Paths.Data, s.Paths.Config, s.Paths.Cache, filepath.Join(s.Paths.Data, ActivityDir)}
	seen := map[string]bool{}
	for _, dir := range dirs {
		if seen[dir] {
			continue
		}
		seen[dir] = true
		if issue, err := checkOne(dir, true, uid); err != nil {
			return out, err
		} else if issue != nil {
			out = append(out, *issue)
		}
		if dir == s.Paths.Cache {
			continue // the advisory store manages its own files
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return out, err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if issue, err := checkOne(filepath.Join(dir, e.Name()), false, uid); err != nil {
				return out, err
			} else if issue != nil {
				out = append(out, *issue)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func checkOne(path string, dir bool, uid int) (*PermissionIssue, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return &PermissionIssue{Path: path, Issue: "symbolic link"}, nil
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != uid {
		return &PermissionIssue{Path: path, Issue: fmt.Sprintf("owned by uid %d", st.Uid)}, nil
	}
	want := os.FileMode(0o600)
	if dir {
		want = 0o700
	}
	if got := fi.Mode().Perm(); got != want {
		if err := os.Chmod(path, want); err != nil {
			return &PermissionIssue{Path: path, Issue: fmt.Sprintf("mode %04o, could not change it: %v", got, err)}, nil
		}
		return &PermissionIssue{Path: path, Issue: fmt.Sprintf("mode %04o tightened to %04o", got, want), Fixed: true}, nil
	}
	return nil, nil
}
