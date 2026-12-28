package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/scan"
)

// Reading again only what changed leaves the findings a full scan leaves.
func TestScanPath(t *testing.T) {
	l := newLab(t)
	l.run("config", "add-folder", l.tree)
	l.run("update")
	l.run("scan")
	before := l.read()
	var f contract.Finding
	for _, x := range before.Findings {
		if x.Ecosystem == "npm" && x.State == "open" && len(x.Locations) == 1 && x.Locations[0].Fixed != "" && strings.HasSuffix(x.Locations[0].Path, "package-lock.json") {
			f = x
			break
		}
	}
	if f.ID == "" {
		t.Fatal("the tree has too few findings")
	}
	lock := f.Locations[0].Path
	original, err := os.ReadFile(lock)
	if err != nil {
		t.Fatal(err)
	}
	state := func() string { return findingByID(l.read(), f.ID).State }

	// Changed.
	setVersion(t, lock, f.Package, "99.0.0")
	l.likeAFullScan("scan", "--path", lock)
	if state() != "resolved" {
		t.Errorf("changed: %s", state())
	}
	if got := l.read().Scan.FinishedAt; !got.Equal(before.Scan.FinishedAt) {
		t.Errorf("the date of the last scan moved: %v", got)
	}
	if out := l.run("log"); !strings.Contains(out, "what changed was read (+0 ~1 −0)") {
		t.Errorf("log:\n%s", out)
	}

	// Being written: what the last read saw stays, and it is an error.
	os.WriteFile(lock, original[:len(original)/2], 0o644)
	held, _ := json.Marshal(l.read())
	if code, out := l.try("scan", "--path", lock); code != ExitError || !strings.Contains(out, "could not read") {
		t.Errorf("half written: %d\n%s", code, out)
	}
	if now, _ := json.Marshal(l.read()); string(now) != string(held) {
		t.Error("half written: the findings changed")
	}

	// New, in a repo the last scan did not know, and in the one it did.
	os.WriteFile(lock, original, 0o644)
	repo := filepath.Join(l.tree, "new")
	os.MkdirAll(filepath.Join(repo, ".git"), 0o755)
	os.WriteFile(filepath.Join(repo, "package-lock.json"), original, 0o644)
	l.likeAFullScan("scan", "--path", lock, "--path", filepath.Join(repo, "package-lock.json"))
	if got := findingByID(l.read(), f.ID); got.State != "open" || len(got.Locations) != 2 {
		t.Errorf("new: %s, %d locations", got.State, len(got.Locations))
	}

	// Gone, one of them; then with its folder.
	os.RemoveAll(repo)
	l.likeAFullScan("scan", "--path", filepath.Join(repo, "package-lock.json"))
	if got := findingByID(l.read(), f.ID); got.State != "open" || len(got.Locations) != 1 {
		t.Errorf("one gone: %s, %d locations", got.State, len(got.Locations))
	}
	os.Remove(lock)
	l.likeAFullScan("scan", "--path", lock)
	if state() != "resolved" {
		t.Errorf("gone: %s", state())
	}

	// Another ecosystem, and a manifest: it says what is for development.
	os.WriteFile(lock, original, 0o644)
	manifest := filepath.Join(filepath.Dir(lock), "package.json")
	var m map[string]any
	b, _ := os.ReadFile(manifest)
	json.Unmarshal(b, &m)
	m["devDependencies"], m["dependencies"] = m["dependencies"], map[string]any{}
	b, _ = json.Marshal(m)
	os.WriteFile(manifest, b, 0o644)
	py := filepath.Join(l.tree, "svc-000", "poetry.lock")
	os.WriteFile(py, nil, 0o644) // no packages: an empty TOML file is valid
	l.likeAFullScan("scan", "--path", manifest, "--path", py)

	// On a disk that is not connected nothing is gone.
	os.Rename(l.tree, l.tree+".off")
	if code, out := l.try("scan", "--path", lock); code != ExitError || !strings.Contains(out, "could not read") || state() != "open" {
		t.Errorf("disconnected: %d %s\n%s", code, state(), out)
	}
	os.Rename(l.tree+".off", l.tree)

	if code, _ := l.try("scan", "--path", lock, "--finding", f.ID); code != ExitError {
		t.Error("--path with --finding was accepted")
	}
	// Without the saved inventory it is a full scan.
	os.Remove(filepath.Join(l.st.Paths.Cache, scan.InputFile))
	l.run("scan", "--path", lock)
	if !l.read().Scan.FinishedAt.Equal(l.now) {
		t.Error("without a saved inventory it did not scan")
	}
}
