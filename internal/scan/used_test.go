package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/fix"
)

func TestUseShellHistory(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.Local)
	ago := func(days int) time.Time { return now.AddDate(0, 0, -days) }
	home, cellar := t.TempDir(), t.TempDir()
	finding := func(name, program string) contract.Finding {
		keg := filepath.Join(cellar, name, "1.0")
		os.MkdirAll(filepath.Join(keg, "bin"), 0o755)
		if program != "" {
			os.WriteFile(filepath.Join(keg, "bin", program), nil, 0o755)
		}
		return contract.Finding{Locations: []contract.Location{{Machine: Local, Path: filepath.Join(keg, "INSTALL_RECEIPT.json"),
			Unneeded: fix.RemoveFormula(name, "", nil)}}}
	}
	all := func() []contract.Finding {
		return []contract.Finding{finding("ripgrep", "rg"), finding("virtualenv", "virtualenv"), finding("tmux", "tmux"), finding("fonts", ""),
			{Locations: []contract.Location{{Machine: Local, Path: "/x", Unneeded: fix.IdleRepo("2025-01-01")}}}}
	}
	codes := func(fs []contract.Finding) string {
		var out []string
		for _, f := range fs {
			if u := f.Locations[0].Unneeded; u == nil {
				out = append(out, "-")
			} else {
				out = append(out, strings.TrimPrefix(u.Reasons[0].Code, "unneeded_"))
			}
		}
		return strings.Join(out, " ")
	}
	history := func(oldest int) {
		os.WriteFile(filepath.Join(home, ".zsh_history"), fmt.Appendf(nil, ": %d:0;ls\n: %d:0;virtualenv --secret hunter2\n: %d:0;cat x | rg y\n",
			ago(oldest).Unix(), ago(200).Unix(), ago(89).Unix()), 0o600)
	}
	history(400)
	on, off := true, false

	fs := all()
	// Off, only which formulas have programs is noted, once.
	if !UseShellHistory(fs, nil, home, now) || !fs[0].Locations[0].Unneeded.HasPrograms || fs[3].Locations[0].Unneeded.HasPrograms {
		t.Error("the programs were not noted")
	}
	if UseShellHistory(fs, &off, home, now) || codes(fs) != "formula formula formula formula idle_repo" {
		t.Errorf("not on: %s", codes(fs))
	}
	if !UseShellHistory(fs, &on, home, now) || codes(fs) != "- formula_used formula_unrun formula idle_repo" {
		t.Errorf("on: %s", codes(fs))
	}
	u := fs[1].Locations[0].Unneeded
	if a := u.Reasons[0].Args; len(a) != 2 || a[1] != ago(200).Format(dayLayout) || u.Command == nil || strings.Contains(u.Text, "hunter2") {
		t.Errorf("used: %+v", u)
	}
	if a := fs[2].Locations[0].Unneeded.Reasons[0].Args; a[1] != ago(400).Format(dayLayout) {
		t.Errorf("unseen since: %v", a)
	}
	if UseShellHistory(fs, &on, home, now) {
		t.Error("the second time changed something")
	}
	// Turned off, its days go.
	if !UseShellHistory(fs, &off, home, now) || codes(fs) != "- formula formula formula idle_repo" {
		t.Errorf("off again: %s", codes(fs))
	}
	// A history that does not go back enough says nothing of what it lacks.
	os.WriteFile(filepath.Join(home, ".zsh_history"), fmt.Appendf(nil, ": %d:0;ls\n", ago(10).Unix()), 0o600)
	fs = all()
	if UseShellHistory(fs, &on, home, now); codes(fs) != "formula formula formula formula idle_repo" {
		t.Errorf("short history: %s", codes(fs))
	}
	os.Remove(filepath.Join(home, ".zsh_history"))
	if UseShellHistory(fs, &on, home, now); codes(fs) != "formula formula formula formula idle_repo" {
		t.Errorf("no history: %s", codes(fs))
	}
}
