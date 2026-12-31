// Package activity reads the activity log and sums each run up in one line.
// Writing is the store's job (store.AppendActivity), which
// redacts secrets and applies the retention.
package activity

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

// Run is the lines of one run, in the order they were written.
type Run struct {
	ID    string
	At    time.Time // of its first line
	Lines []contract.Activity
}

// Read returns the runs with a line on or after since, oldest first, and how
// many lines were left out because they are not valid activity lines of a
// version this build reads. A last line cut by a crash is skipped by the
// store and not counted.
func Read(st *store.Store, since time.Time) ([]Run, int, error) {
	days, err := st.ActivityDays()
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	first := since.Local().Format("2006-01-02")
	byID := map[string]*Run{}
	var order []string
	bad := 0
	for _, day := range days {
		if day < first {
			continue
		}
		lines, err := st.ReadActivity(day)
		if err != nil {
			return nil, 0, err
		}
		for _, raw := range lines {
			var a contract.Activity
			if _, err := contract.CheckHeader(raw, contract.KindActivity); err != nil {
				bad++
				continue
			}
			if err := json.Unmarshal(raw, &a); err != nil || a.Run == "" || a.Type == "" {
				bad++
				continue
			}
			if a.At.Before(since) {
				continue
			}
			r, ok := byID[a.Run]
			if !ok {
				r = &Run{ID: a.Run, At: a.At}
				byID[a.Run] = r
				order = append(order, a.Run)
			}
			r.Lines = append(r.Lines, a)
		}
	}
	runs := make([]Run, 0, len(order))
	for _, id := range order {
		runs = append(runs, *byID[id])
	}
	sort.SliceStable(runs, func(i, j int) bool { return runs[i].At.Before(runs[j].At) })
	return runs, bad, nil
}

// Summary sums a run up in one line, such as "312 new advisories · 309 not
// installed · 3 versions not affected · 0 affect you".
func Summary(r Run) string {
	var parts []string
	add := func(format string, a ...any) { parts = append(parts, fmt.Sprintf(format, a...)) }
	count := map[string]int{}
	decisions := map[string]int{}
	for _, a := range r.Lines {
		count[a.Type]++
		switch a.Type {
		case "scan":
			pk := 0
			for _, m := range a.Machines {
				pk += m.Packages
			}
			s := fmt.Sprintf("scan of %s on %s in %s", plural(pk, "package"), plural(len(a.Machines), "machine"), (time.Duration(a.DurationMS) * time.Millisecond).Round(100*time.Millisecond))
			if c := a.Changes; c != nil && c.Installed.Count+c.Updated.Count+c.Removed.Count > 0 {
				s += fmt.Sprintf(" (+%d ~%d −%d)", c.Installed.Count, c.Updated.Count, c.Removed.Count)
			}
			add("%s", s)
		case "reread":
			if c := a.Changes; c != nil {
				add("what changed was read (+%d ~%d −%d)", c.Installed.Count, c.Updated.Count, c.Removed.Count)
			}
		case "update":
			changed, bad := 0, []string{}
			for _, s := range a.Sources {
				changed += s.RecordsChanged
				if s.Mode == "rejected" || s.Mode == "error" {
					bad = append(bad, s.Name+" "+s.Mode)
				}
			}
			s := fmt.Sprintf("advisories updated: %s changed", plural(changed, "record"))
			if len(bad) > 0 {
				s += " (" + strings.Join(bad, ", ") + ")"
			}
			add("%s", s)
		case "match":
			ni := 0
			for _, n := range a.NotInstalled {
				ni += n
			}
			s := fmt.Sprintf("%s · %d not installed · %s not affected", plural(a.NewAdvisories, "new advisory"), ni, plural(len(a.VersionNotAffected), "version"))
			if a.Muted > 0 {
				s += fmt.Sprintf(" · %d muted", a.Muted)
			}
			add("%s · %d affect you", s, a.Affecting)
		case "decision":
			k := a.Change
			if a.Origin != nil && a.Origin.Via == "app" {
				k += " from the app"
			}
			decisions[k]++
		case "claude":
			what := a.Finding
			if n := len(a.Findings); n > 0 {
				what = fmt.Sprintf("%d findings", n)
			}
			if a.Detail == "clipboard" {
				add("%s: prompt for Claude copied", what)
			} else {
				add("%s sent to Claude (%s)", what, a.Detail)
			}
		}
	}
	if len(decisions) > 0 {
		keys := make([]string, 0, len(decisions))
		for k := range decisions {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var ds []string
		for _, k := range keys {
			ds = append(ds, fmt.Sprintf("%d %s", decisions[k], k))
		}
		add("decisions: %s", strings.Join(ds, ", "))
	}
	if n := count["resolution"]; n > 0 {
		add("%d resolved", n)
	}
	if n := count["identity"]; n > 0 {
		add("%s merged or split", plural(n, "finding"))
	}
	if n := count["config"]; n > 0 {
		add("%s changed", plural(n, "setting"))
	}
	if n := count["error"]; n > 0 {
		add("%s", plural(n, "error"))
	}
	if len(parts) == 0 {
		return "nothing logged"
	}
	return strings.Join(parts, " · ")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	if strings.HasSuffix(word, "y") {
		return fmt.Sprintf("%d %sies", n, word[:len(word)-1])
	}
	return fmt.Sprintf("%d %ss", n, word)
}
