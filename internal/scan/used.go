package scan

import (
	"os"
	"path/filepath"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/fix"
	"github.com/heedguard/heedguard/internal/shellhist"
)

// usedWithin is how recent a use has to be for a formula nothing needs to be
// left alone.
const usedWithin = 90 * 24 * time.Hour

// UseShellHistory looks up in the shell's history the formulas that the
// findings say could be removed: it takes that back for one used lately, and
// says of the others when they were last used. With on nil, the user has not
// been told yet, or false, the history is not read and the findings say
// nothing of it. It reports whether it changed anything.
//
// Nothing of the history is kept but the day that the finding says. A Volta
// release is not looked up: the history does not say which one ran.
func UseShellHistory(fs []contract.Finding, on *bool, home string, now time.Time) (changed bool) {
	type place struct {
		u        **contract.Unneeded
		programs []string
	}
	var places []place
	programs := map[string]bool{}
	folders := map[string][]string{}
	for i := range fs {
		for j := range fs[i].Locations {
			l := &fs[i].Locations[j]
			if l.Unneeded == nil || l.Machine != Local || !fix.IsUnneededFormula(l.Unneeded) {
				continue
			}
			keg := filepath.Dir(l.Path)
			names, seen := folders[keg]
			if !seen {
				names = kegPrograms(keg)
				folders[keg] = names
				for _, n := range names {
					programs[n] = true
				}
			}
			places = append(places, place{&l.Unneeded, names})
		}
	}
	var h *shellhist.History
	if on != nil && *on && len(programs) > 0 {
		h = shellhist.Read(home, programs, now)
	}
	day := func(t time.Time) string { return t.Local().Format(dayLayout) }
	for _, p := range places {
		last, since := "", ""
		// A formula without programs, or a short history, proves nothing.
		if h != nil && len(p.programs) > 0 {
			switch at := h.Last(p.programs); {
			case now.Sub(at) <= usedWithin:
				*p.u, changed = nil, true
				continue
			case !at.IsZero():
				last = day(at)
			case now.Sub(h.Since) > usedWithin:
				since = day(h.Since)
			}
		}
		u := fix.FormulaLastUsed(*p.u, last, since)
		u.HasPrograms = len(p.programs) > 0
		if u.Text != (*p.u).Text || u.HasPrograms != (*p.u).HasPrograms {
			*p.u, changed = u, true
		}
	}
	return changed
}

// kegPrograms are the names of what a formula puts in its bin and sbin.
func kegPrograms(keg string) []string {
	var out []string
	for _, d := range []string{"bin", "sbin"} {
		es, _ := os.ReadDir(filepath.Join(keg, d))
		for _, e := range es {
			if !e.IsDir() {
				out = append(out, e.Name())
			}
		}
	}
	return out
}
