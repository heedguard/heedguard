package fix

import (
	"path/filepath"
	"strings"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/match"
	"github.com/heedguard/heedguard/internal/reason"
)

// The commands that remove something instead of updating it. They
// are offered beside the fix, never as it, and are not part of the site's
// command.

// removal is a fact and its command, left out when it is the location's own.
func removal(why reason.Reason, sh *shell, own *contract.Command) *contract.Unneeded {
	u := &contract.Unneeded{Text: why.Text, Reasons: contract.Reasons(why.Reason)}
	if sh != nil && (own == nil || own.Text != sh.text()) {
		u.Command = &contract.Command{Template: sh.template, Text: sh.text()}
	}
	return u
}

// RemoveFormula is `brew uninstall 'F'`, for a formula nothing installed
// needs. brew refuses it, and says why, if something came to need it since.
func RemoveFormula(name, tap string, own *contract.Command) *contract.Unneeded {
	full := name
	if tap != "" && tap != "homebrew/core" {
		full = tap + "/" + name
	}
	if checkName("Homebrew", full) != nil {
		return nil
	}
	return removal(reason.New("unneeded_formula", name),
		&shell{template: "brew-uninstall", base: []string{"brew", "uninstall"}, args: []arg{{"Homebrew", full, "", ""}}}, own)
}

// IsUnneededFormula reports whether u is RemoveFormula's, with what the
// shell's history says of it or without.
func IsUnneededFormula(u *contract.Unneeded) bool {
	return len(u.Reasons) == 1 && strings.HasPrefix(u.Reasons[0].Code, "unneeded_formula") && len(u.Reasons[0].Args) > 0
}

// FormulaLastUsed is u with the day the shell's history last has the formula
// on, or since when it does not have it; with neither, it says nothing of the
// history.
func FormulaLastUsed(u *contract.Unneeded, last, since string) *contract.Unneeded {
	name := u.Reasons[0].Args[0]
	why := reason.New("unneeded_formula", name)
	switch {
	case last != "":
		why = reason.New("unneeded_formula_used", name, last)
	case since != "":
		why = reason.New("unneeded_formula_unrun", name, since)
	}
	return &contract.Unneeded{Text: why.Text, Reasons: contract.Reasons(why.Reason), Command: u.Command}
}

// RemoveVoltaNode deletes the folder of a Node release Volta installed, for
// one nothing asks for: Volta has no command to uninstall it. newer is a
// later release of its line that is installed too, "" when there is none.
func RemoveVoltaNode(folder, newer string, own *contract.Command) *contract.Unneeded {
	v := filepath.Base(folder)
	if checkVersion("Node", v) != nil || checkPath(folder) != nil || filepath.Clean(folder) != folder ||
		filepath.Base(filepath.Dir(folder)) != "node" {
		return nil
	}
	why := reason.New("unneeded_node", v)
	if newer != "" {
		why = reason.New("unneeded_node_newer", v, newer)
	}
	return removal(why, &shell{template: "volta-remove-node", base: []string{"rm", "-rf", "--", quote(folder)}}, own)
}

// IdleRepo says since when a repo has no activity. No command: whether to
// delete a repo is not for a tool to propose.
func IdleRepo(since string) *contract.Unneeded {
	return removal(reason.New("idle_repo", since), nil, nil)
}

// NewerRelease is the latest of the installed versions of a runtime that is
// later than v and of its line, "" when there is none.
func NewerRelease(eco, v string, installed []string) string {
	newest := ""
	for _, x := range installed {
		if releaseLine(eco, x) != releaseLine(eco, v) {
			continue
		}
		over := v
		if newest != "" {
			over = newest
		}
		if c, err := match.Compare(eco, x, over); err == nil && c > 0 {
			newest = x
		}
	}
	return newest
}
