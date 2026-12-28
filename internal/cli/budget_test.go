package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/budget"
	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/inventory"
)

// TestMain runs a command of the engine in a child process when the budget
// test asks for one, so that its memory and CPU are measured alone.
func TestMain(m *testing.M) {
	if os.Getenv("HEEDGUARD_BUDGET_CHILD") == "1" {
		base := os.Getenv("HEEDGUARD_BUDGET_URL")
		newUpdater = func(cache string) *advisories.Updater {
			u := advisories.NewUpdater(cache)
			u.CVEListBase = "" // no list of every CVE
			budget.Point(u, base)
			return u
		}
		home := os.Getenv("HOME")
		// Only the corpus: not the Homebrew, apps or runtimes of the machine.
		inventoryEnv = func() (inventory.Env, error) { return inventory.Env{Home: home}, nil }
		os.Exit(Run(strings.Split(os.Getenv("HEEDGUARD_BUDGET_ARGS"), "\t"), os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

type measured struct {
	wall, cpu time.Duration
	rss       int64
	out       string
}

// child runs one command of the engine in a new process.
func child(t *testing.T, home, url string, args ...string) measured {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "HEEDGUARD_BUDGET_CHILD=1", "HEEDGUARD_BUDGET_URL="+url, "HOME="+home,
		"HEEDGUARD_BUDGET_ARGS="+strings.Join(args, "\t"), "GOMEMLIMIT=")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	start := time.Now()
	err := cmd.Run()
	u := measured{wall: time.Since(start), out: out.String()}
	if err != nil {
		t.Fatalf("heedguard %s: %v\n%s", strings.Join(args, " "), err, out.String())
	}
	ru := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	u.cpu = time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
	u.rss = ru.Maxrss
	if runtime.GOOS == "linux" {
		u.rss *= 1024 // kilobytes there, bytes on macOS
	}
	return u
}

// TestBudgets checks the resource budgets on the reference
// corpus: a full scan, an incremental update with its match, and the disk.
// It is slow, so it runs only with HEEDGUARD_BUDGET=1 (tools/validate.sh
// sets it).
func TestBudgets(t *testing.T) {
	if os.Getenv("HEEDGUARD_BUDGET") != "1" {
		t.Skip("set HEEDGUARD_BUDGET=1 to measure the resource budgets")
	}
	spec := budget.Reference
	// As a real home folder is, without links: ~/Library is not walked.
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	tree, home := filepath.Join(dir, "Developer"), filepath.Join(dir, "home")
	if err := budget.Tree(tree, spec); err != nil {
		t.Fatal(err)
	}
	if err := budget.Home(home, spec); err != nil {
		t.Fatal(err)
	}
	src := budget.NewSource(spec)
	srv := httptest.NewServer(src)
	defer srv.Close()

	child(t, home, srv.URL, "config", "add-folder", tree)
	full := child(t, home, srv.URL, "update")
	scan := child(t, home, srv.URL, "scan")
	src.Change(time.Now().UTC().Add(-time.Minute))
	upd := child(t, home, srv.URL, "update")
	if !strings.Contains(upd.out, "incremental") || !strings.Contains(upd.out, "Matched again") {
		t.Fatalf("the update was not incremental with a match:\n%s", upd.out)
	}
	// One lockfile read again, and everything installed outside repos.
	path := child(t, home, srv.URL, "scan", "--path", filepath.Join(tree, "app-000", "package-lock.json"))
	global := child(t, home, srv.URL, "scan", "--path", filepath.Join(home, ".vscode", "extensions"))
	// A finding of a lockfile checked again, as the app does.
	found, err := os.ReadFile(filepath.Join(home, "Library", "Application Support", "HeedGuard", "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc contract.Findings
	if err := json.Unmarshal(found, &doc); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(doc.Findings, func(f contract.Finding) bool {
		return f.Kind == "advisory" && f.Ecosystem == "npm" && f.State == "open"
	})
	if i < 0 {
		t.Fatal("no finding to check again")
	}
	again := child(t, home, srv.URL, "scan", "--finding", doc.Findings[i].ID)
	if !strings.Contains(again.out, doc.Findings[i].ID+": open") {
		t.Errorf("checked again:\n%s", again.out)
	}
	// What launchd runs every few minutes, when nothing changed.
	child(t, home, srv.URL, "scan", "--quiet")
	idle := child(t, home, srv.URL, "run")
	if idle.out != "" {
		t.Errorf("the idle run did something:\n%s", idle.out)
	}
	disk, err := budget.DirSize(home)
	if err != nil {
		t.Fatal(err)
	}

	// A check over its budget with a known cause names the issue that
	// brings it down and a ceiling it may not pass meanwhile. Once it is
	// within the budget the test fails until the exception is removed.
	type check struct {
		name       string
		got, limit float64
		unit       string
		issue      string
		ceiling    float64
	}
	mb := func(b int64) float64 { return float64(b) / (1 << 20) }
	checks := []check{
		{"scan time", scan.wall.Seconds(), budget.ScanWall.Seconds(), "s", "", 0},
		{"scan CPU", scan.cpu.Seconds(), budget.ScanCPU.Seconds(), "s", "", 0},
		{"scan memory", mb(scan.rss), mb(budget.ScanMemory), "MB", "", 0},
		{"path time", path.wall.Seconds(), budget.PathWall.Seconds(), "s", "", 0},
		{"path memory", mb(path.rss), mb(budget.ScanMemory), "MB", "", 0},
		{"globals time", global.wall.Seconds(), budget.PathWall.Seconds(), "s", "", 0},
		{"check time", again.wall.Seconds(), budget.RecheckWall.Seconds(), "s", "", 0},
		{"check memory", mb(again.rss), mb(budget.ScanMemory), "MB", "", 0},
		{"idle run CPU", idle.cpu.Seconds(), budget.LookCPU.Seconds(), "s", "", 0},
		{"idle run memory", mb(idle.rss), mb(budget.UpdateMemory), "MB", "", 0},
		{"update time", upd.wall.Seconds(), budget.UpdateWall.Seconds(), "s", "", 0},
		{"update memory", mb(upd.rss), mb(budget.UpdateMemory), "MB", "", 0},
		{"disk", mb(disk), mb(budget.Disk), "MB", "", 0},
	}
	t.Logf("reference corpus: %d npm, %d PyPI, %d crates.io and %d RubyGems packages in %d repos, %d installs of each runtime; %d npm, %d PyPI, %d Go, %d crates.io, %d RubyGems, %d Node.js and %d CPython advisories; %d changed",
		spec.Repos*spec.NPMPerRepo, spec.PyPIRepos*spec.PyPIPerRepo, spec.RustRepos*spec.RustPerRepo, spec.RubyRepos*spec.RubyPerRepo,
		spec.Repos+spec.PyPIRepos+spec.RustRepos+spec.RubyRepos, spec.Runtimes, spec.NPMAdv, spec.PyPIAdv, spec.GoAdv, spec.CratesAdv, spec.GemAdv,
		spec.NodeAdv, spec.CPythonAdv, spec.Changed)
	t.Logf("scan: %s", strings.TrimSpace(strings.SplitN(scan.out, "\n", 2)[0]))
	t.Logf("first full download (no budget): %.1f s, %.0f MB", full.wall.Seconds(), mb(full.rss))
	for _, c := range checks {
		pct := 100 * c.got / c.limit
		line := fmt.Sprintf("%-14s %7.1f %s of %5.0f %s (%3.0f%%)", c.name, c.got, c.unit, c.limit, c.unit, pct)
		switch {
		case c.issue != "" && pct <= 100:
			t.Errorf("within budget now: %s; remove the exception for %s", line, c.issue)
		case c.issue != "" && c.got > c.ceiling:
			t.Errorf("over budget and over the ceiling of %.0f %s while %s is open: %s", c.ceiling, c.unit, c.issue, line)
		case c.issue != "":
			t.Logf("%s  over budget, known: %s", line, c.issue)
		case pct > 100:
			t.Errorf("over budget: %s", line)
		case pct > 80:
			t.Logf("%s  close to the budget", line)
		default:
			t.Log(line)
		}
	}
}
