package scan

// Noticing what changed since the last scan, without reading it: the change
// times of the folders and lockfiles that it saw, and of what is installed
// outside repos. Paths reads what this finds.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/gob"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/store"
	"github.com/heedguard/heedguard/internal/walk"
)

// WatchFile holds the change times, in the cache folder. Its own modification
// time says when they were last compared.
const WatchFile = "watch.gob.gz"

const (
	watchVersion = 1
	maxWatch     = 512 << 20 // unpacked
)

// ErrNoWatch means that there is nothing to compare with: the file is
// missing, damaged or of another configuration. Only a whole scan will do.
var ErrNoWatch = errors.New("no usable list of what the last scan saw")

type watchList struct {
	Version int
	// Config is what the list depends on: the folders watched and left out.
	Config string
	// Plugins are the folders of Claude Code's plugins, walked on their own.
	Plugins []string
	Seen    walk.Seen
	Globals map[string]int64
}

func newWatchList(env inventory.Env, cfg contract.Config) *watchList {
	return &watchList{Version: watchVersion, Config: watchConfig(env, cfg), Globals: inventory.GlobalTimes(env),
		Seen: walk.Seen{Dirs: map[string]int64{}, Files: map[string]int64{}}}
}

func (l *watchList) add(s *walk.Seen) {
	maps.Copy(l.Seen.Dirs, s.Dirs)
	maps.Copy(l.Seen.Files, s.Files)
}

func watchConfig(env inventory.Env, cfg contract.Config) string {
	b, _ := json.Marshal([]any{env.Home, cfg.WatchedFolders, cfg.ExcludedFolders})
	return string(b)
}

// SaveWatch keeps what this scan saw, for LookForChanges. It goes after
// Save: with an older list, what changed is only read once more.
func (in *Input) SaveWatch(cache string, now time.Time) error {
	if in.watch == nil {
		return nil
	}
	return in.watch.save(cache, now)
}

func (l *watchList) save(cache string, now time.Time) error {
	var b bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	if err := gob.NewEncoder(zw).Encode(l); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	path := filepath.Join(cache, WatchFile)
	if err := store.WriteAtomic(path, b.Bytes()); err != nil {
		return err
	}
	return os.Chtimes(path, now, now)
}

func loadWatch(cache string) (*watchList, error) {
	f, err := os.Open(filepath.Join(cache, WatchFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoWatch
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return nil, ErrNoWatch
	}
	var l watchList
	if err := gob.NewDecoder(io.LimitReader(zr, maxWatch)).Decode(&l); err != nil || l.Version != watchVersion {
		return nil, ErrNoWatch
	}
	return &l, nil
}

// LastLook is when the changes were last looked for, or the zero time.
func LastLook(cache string) time.Time {
	info, err := os.Stat(filepath.Join(cache, WatchFile))
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// Changes is what LookForChanges found.
type Changes struct {
	// Paths are for Paths: lockfiles and manifests that are new, changed or
	// gone, and folders with global packages where something is.
	Paths []string
	next  *watchList
	same  bool
}

// LookForChanges compares what is there with what the last scan, or the last
// look, saw. It returns ErrNoWatch when it cannot tell.
func LookForChanges(cache string, env inventory.Env, cfg contract.Config, now time.Time) (*Changes, error) {
	l, err := loadWatch(cache)
	if err != nil {
		return nil, err
	}
	if l.Config != watchConfig(env, cfg) {
		return nil, ErrNoWatch
	}
	roots, skip := Roots(env.Home, cfg)
	for _, d := range l.Plugins {
		roots = append(roots, walk.Root{Path: d})
	}
	next := &watchList{Version: watchVersion, Config: l.Config, Plugins: l.Plugins, Globals: inventory.GlobalTimes(env)}
	seen, changed, relisted := walk.Poll(roots, walk.Options{Now: now, Skip: skip}, &l.Seen)
	next.Seen = *seen
	return &Changes{Paths: slices.Concat(changed, inventory.GlobalsChanged(env, l.Globals, next.Globals)),
		next: next, same: relisted == 0 && len(changed) == 0 && maps.Equal(l.Globals, next.Globals)}, nil
}

// Done says that the changes were read, so that the next look starts from
// here. Until then they are found again.
func (c *Changes) Done(cache string, now time.Time) error {
	if c.same {
		return os.Chtimes(filepath.Join(cache, WatchFile), now, now)
	}
	return c.next.save(cache, now)
}
