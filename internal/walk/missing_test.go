package walk

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestMissing(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	old := volumes
	volumes = filepath.Join(dir, "Volumes")
	defer func() { volumes = old }()
	for _, d := range []string{"Volumes/Empty", "Volumes/Used/code", "plain"} {
		os.MkdirAll(filepath.Join(dir, d), 0o755)
	}
	os.Symlink(filepath.Join(dir, "Volumes/Gone"), filepath.Join(dir, "link"))
	for _, c := range []struct {
		root, resolved string
		missing        bool
	}{
		{"Volumes/Gone/code", "Volumes/Gone/code", true},
		{"link/code", "Volumes/Gone/code", true},
		{"Volumes/Empty", "Volumes/Empty", true}, // a mount point left behind
		{"Volumes/Used", "Volumes/Used", false},
		{"plain", "plain", false}, // empty, but not a mount point
	} {
		got, missing := Missing(filepath.Join(dir, c.root))
		if got != filepath.Join(dir, c.resolved) || missing != c.missing {
			t.Errorf("%s: %s, %v", c.root, got, missing)
		}
	}
}

// The system folders at a volume's root are not entered and are no error; any
// other folder that cannot be read still is, and the same names elsewhere
// are walked.
func TestVolumeSystemFolders(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	old := volumes
	volumes = filepath.Join(dir, "Volumes")
	defer func() { volumes = old }()
	disk := filepath.Join(volumes, "Work Disk")
	lock := func(p string) {
		os.MkdirAll(p, 0o755)
		os.Chmod(p, 0)
		t.Cleanup(func() { os.Chmod(p, 0o755) })
	}
	for _, n := range []string{".Trashes", ".Spotlight-V100", ".fseventsd", ".DocumentRevisions-V100", ".TemporaryItems",
		".PKInstallSandboxManager", ".PKInstallSandboxManager-SystemSoftware"} {
		lock(filepath.Join(disk, n))
	}
	var want []string
	for _, p := range []string{".hidden/app/go.mod", "code/.Trashes/go.mod"} {
		p = filepath.Join(disk, p)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("module x\n"), 0o644)
		want = append(want, p)
	}
	res := Walk([]Root{{Path: disk}}, Options{})
	if len(res.Errors) != 0 || len(res.Denied) != 0 {
		t.Errorf("errors %v, denied %v", res.Errors, res.Denied)
	}
	var got []string
	for _, c := range res.Candidates {
		got = append(got, c.Path)
	}
	if !slices.Equal(got, want) {
		t.Errorf("candidates %v, want %v", got, want)
	}

	if os.Getuid() == 0 {
		t.Skip("root reads every folder")
	}
	private := filepath.Join(disk, ".private")
	lock(private)
	res = Walk([]Root{{Path: disk}}, Options{})
	if len(res.Errors) != 1 || !slices.Equal(res.Denied, []string{private}) {
		t.Errorf("errors %v, denied %v", res.Errors, res.Denied)
	}
}

func TestWithin(t *testing.T) {
	if !Within("/a/b", []string{"/a"}) || !Within("/a", []string{"/a"}) || Within("/ab", []string{"/a"}) || Within("/a", nil) {
		t.Error("Within")
	}
}
