package scan

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/walk"
)

func TestIdleRepos(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	ago := func(days int) time.Time { return now.AddDate(0, 0, -days) }
	idle := idleRepos([]walk.Repo{
		{Root: "/old", LastActivity: ago(200)},
		{Root: "/recent", LastActivity: ago(179)},
		{Root: "/unknown"},
		{Root: "/main", LastActivity: ago(400)},
		{Root: "/tree", Worktree: true, MainRepo: "/main", LastActivity: ago(3)},
		{Root: "/main2", LastActivity: ago(400)},
		{Root: "/tree2", Worktree: true, MainRepo: "/main2", LastActivity: ago(300)},
	}, now)
	if len(idle) != 3 || !idle["/old"].Equal(ago(200)) || !idle["/main2"].Equal(ago(300)) || !idle["/tree2"].Equal(ago(300)) {
		t.Errorf("idle: %v", idle)
	}
	p := Package{Source: "npm-lockfile", Repo: "/old"}
	if u := unneeded(&p, idle, nil); u == nil || u.Command != nil || u.Reasons[0].Code != "idle_repo" {
		t.Errorf("a package of an idle repo: %+v", u)
	}
	for name, p := range map[string]Package{
		"an active repo": {Source: "npm-lockfile", Repo: "/recent"},
		"no repo":        {Source: "npm-lockfile"},
		"a server":       {Source: "homebrew-formula", Name: "x", Unneeded: "/x", Machine: "web"},
	} {
		if u := unneeded(&p, idle, nil); u != nil {
			t.Errorf("%s: %+v", name, u)
		}
	}
}

// A Node release of Volta that is not the default and nothing asks for,
// with the packages inside it.
func TestUnneededVoltaNode(t *testing.T) {
	home := t.TempDir()
	image := filepath.Join(home, "tools/image/node")
	for _, v := range []string{"22.22.2", "24.24.0", "24.25.0", "26.0.0"} {
		os.MkdirAll(filepath.Join(image, v), 0o755)
	}
	os.MkdirAll(filepath.Join(home, "tools/user"), 0o755)
	platform := filepath.Join(home, "tools/user/platform.json")
	os.WriteFile(platform, []byte(`{"node":{"runtime":"26.0.0"}}`), 0o644)
	project := filepath.Join(t.TempDir(), "package.json")
	os.WriteFile(project, []byte(`{"volta":{"node":"22.22.2"}}`), 0o644)
	in := Input{Packages: []Package{
		{Name: "node", Source: "runtime", Manager: "volta", Version: "24.24.0", Path: filepath.Join(image, "24.24.0")},
		{Name: "tar", Source: "npm-global", Version: "6.0.0", Path: filepath.Join(image, "24.24.0/lib/node_modules/npm/node_modules/tar")},
		{Name: "node", Source: "runtime", Manager: "volta", Version: "22.22.2", Path: filepath.Join(image, "22.22.2")},
		{Name: "node", Source: "runtime", Manager: "volta", Version: "26.0.0", Path: filepath.Join(image, "26.0.0")},
		{Name: "tar", Source: "npm-lockfile", Version: "6.0.0", Path: "/code/package-lock.json"},
	}}
	cands := map[string]walk.Candidate{project: {Path: project}}
	marked := func(all bool) (n int) {
		in.voltaPins(home, cands, all)
		for _, p := range in.Packages {
			if p.Unneeded != "" {
				n++
			}
		}
		return n
	}
	old := filepath.Join(image, "24.24.0")
	if n := marked(true); n != 2 || in.Packages[0].Unneeded != old || in.Packages[1].Unneeded != old || in.Packages[1].Newer != "24.25.0" {
		t.Errorf("%d unneeded: %+v", n, in.Packages)
	}
	if n := marked(false); n != 0 {
		t.Errorf("without every project: %d", n)
	}
	marked(true)
	os.WriteFile(project, []byte(`{"volta":{"node":"lts"}}`), 0o644)
	if n := marked(true); n != 0 {
		t.Errorf("a project that cannot be told: %d", n)
	}
	os.WriteFile(project, []byte(`{"volta":{"node":"24.24.0"}}`), 0o644)
	marked(true)
	if in.Packages[0].Unneeded != "" {
		t.Error("a project asks for it")
	}
	os.WriteFile(platform, []byte(`{}`), 0o644)
	if n := marked(true); n != 0 {
		t.Errorf("without a known default: %d", n)
	}
}

func TestUnreadFolder(t *testing.T) {
	for p, want := range map[string]bool{"/code/package-lock.json": false, "/code/package.json": true, "/code/private": true} {
		if got := unreadFolder([]string{p}); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}
