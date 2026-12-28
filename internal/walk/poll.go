package walk

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// Seen is when each folder a walk listed, and each candidate it found, last
// changed: its ctime, in nanoseconds. A folder's changes when something in it
// is created, renamed or deleted.
type Seen struct {
	Dirs, Files map[string]int64
}

func newSeen() *Seen { return &Seen{Dirs: map[string]int64{}, Files: map[string]int64{}} }

func changeTime(path string) (int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	return changeTimeOf(info), nil
}

// ChangeTime is when what the path leads to last changed, or 0 when there is
// nothing to be seen there.
func ChangeTime(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return changeTimeOf(info)
}

func (w *walker) known(dir string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.res.Seen.Dirs[dir]
	return ok
}

// Poll finds the lockfiles and manifests that are new, changed or gone since
// an earlier walk or Poll with the same roots, by the rules of a walk. It
// lists again only the folders that changed, and opens no lockfile. What is
// on a disk that is not connected, or cannot be read, stays as it was. relisted
// is how many folders it listed; with none and no changes, next equals prev.
func Poll(roots []Root, o Options, prev *Seen) (next *Seen, changed []string, relisted int) {
	o.Track = true
	w := newWalker(o)
	w.polling = true
	next = w.res.Seen

	type root struct {
		path string
		Root
	}
	var there []root
	var away []string
	for _, r := range roots {
		p, missing := Missing(r.Path)
		if missing {
			away = append(away, p)
			continue
		}
		there = append(there, root{p, r})
	}

	// Each time is taken before anything is read, so that a change from here
	// on shows in the next Poll. The files go first: one that is deleted and
	// created again meanwhile changes its folder.
	for p, was := range prev.Files {
		if Within(p, away) {
			next.Files[p] = was
			continue
		}
		info, err := os.Lstat(p)
		switch {
		case err == nil && info.Mode().IsRegular():
			next.Files[p] = changeTimeOf(info)
		case err != nil && !gone(err):
			next.Files[p] = was
		}
	}
	var again []string
	for d, was := range prev.Dirs {
		if Within(d, away) {
			next.Dirs[d] = was
			continue
		}
		info, err := os.Lstat(d)
		if err != nil && gone(err) || err == nil && !info.IsDir() {
			continue
		}
		// Until it is listed it keeps its old time: if that fails, the next
		// Poll tries again. One only in iCloud would be downloaded.
		next.Dirs[d] = was
		if err == nil && changeTimeOf(info) != was && !datalessInfo(info) {
			again = append(again, d)
		}
	}
	for _, r := range there {
		if _, ok := next.Dirs[r.path]; !ok {
			again = append(again, r.path)
		}
	}
	for _, d := range again {
		// The innermost root says what is excluded.
		in := -1
		for i, r := range there {
			if Within(d, []string{r.path}) && (in < 0 || len(r.path) > len(there[in].path)) {
				in = i
			}
		}
		if in < 0 {
			delete(next.Dirs, d)
			continue
		}
		depth := 0
		if rel, err := filepath.Rel(there[in].path, d); err == nil && rel != "." {
			depth = strings.Count(rel, string(filepath.Separator)) + 1
		}
		w.wg.Add(1)
		w.dir(d, depth, "", there[in].excluded())
	}
	w.wg.Wait()

	for p, t := range next.Files {
		if was, ok := prev.Files[p]; !ok || was != t {
			changed = append(changed, p)
		}
	}
	for p := range prev.Files {
		if _, ok := next.Files[p]; !ok {
			changed = append(changed, p)
		}
	}
	slices.Sort(changed)
	return next, changed, len(again)
}

func gone(err error) bool {
	// ENOTDIR: a folder above it is now a file.
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}
