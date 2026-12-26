package walk

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// volumes is where macOS mounts external disks; a seam for the tests.
var volumes = "/Volumes"

// Missing reports whether a watched folder is not there to be read: it does
// not exist, or it is on a disk that is not connected and left its mount
// point behind, empty. It also returns the folder without symbolic links,
// as far as they can be followed: the form the paths of its lockfiles have.
func Missing(root string) (resolved string, missing bool) {
	p, err := filepath.EvalSymlinks(root)
	if err != nil {
		return resolve(root, 0), errors.Is(err, fs.ErrNotExist)
	}
	return p, unmounted(p)
}

// resolve follows the links of a path whose end does not exist.
func resolve(p string, depth int) string {
	p = filepath.Clean(p)
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	if t, err := os.Readlink(p); err == nil && depth < 40 {
		if !filepath.IsAbs(t) {
			t = filepath.Join(filepath.Dir(p), t)
		}
		return resolve(t, depth+1)
	}
	dir := filepath.Dir(p)
	if dir == p {
		return p
	}
	return filepath.Join(resolve(dir, depth), filepath.Base(p))
}

// unmounted reports whether the path's folder in /Volumes is an empty folder
// of the system disk: a mount point without its disk.
func unmounted(p string) bool {
	rel, ok := strings.CutPrefix(p, volumes+"/")
	if !ok {
		return false
	}
	name, _, _ := strings.Cut(rel, "/")
	mount := filepath.Join(volumes, name)
	parent, err := os.Lstat(volumes)
	if err != nil {
		return false
	}
	info, err := os.Lstat(mount)
	if err != nil || !info.IsDir() {
		return false
	}
	a, ok1 := parent.Sys().(*syscall.Stat_t)
	b, ok2 := info.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 || a.Dev != b.Dev {
		return false
	}
	entries, err := readDir(mount)
	return err == nil && len(entries) == 0
}

// Within reports whether path is one of the folders or is below one.
func Within(path string, folders []string) bool {
	for _, f := range folders {
		if path == f || strings.HasPrefix(path, strings.TrimSuffix(f, "/")+"/") {
			return true
		}
	}
	return false
}
