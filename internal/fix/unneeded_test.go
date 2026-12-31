package fix

import (
	"testing"

	"github.com/heedguard/heedguard/internal/contract"
)

func TestRemovals(t *testing.T) {
	const node = "/Users/ana/.volta/tools/image/node/24.24.0"
	for name, c := range map[string]struct {
		got           *contract.Unneeded
		code, command string
	}{
		"a formula":             {RemoveFormula("virtualenv", "homebrew/core", nil), "unneeded_formula", "brew uninstall 'virtualenv'"},
		"of a tap":              {RemoveFormula("tool", "some/tap", nil), "unneeded_formula", "brew uninstall 'some/tap/tool'"},
		"a release of Volta":    {RemoveVoltaNode(node, "", nil), "unneeded_node", "rm -rf -- '" + node + "'"},
		"with a later one":      {RemoveVoltaNode(node, "24.25.0", nil), "unneeded_node_newer", "rm -rf -- '" + node + "'"},
		"the fix is the same":   {RemoveVoltaNode(node, "", &contract.Command{Text: "rm -rf -- '" + node + "'"}), "unneeded_node", ""},
		"the fix is another":    {RemoveFormula("virtualenv", "", &contract.Command{Text: "brew upgrade 'virtualenv'"}), "unneeded_formula", "brew uninstall 'virtualenv'"},
		"a repo has no command": {IdleRepo("2026-01-02"), "idle_repo", ""},
	} {
		if c.got == nil {
			t.Errorf("%s: nothing", name)
			continue
		}
		command := ""
		if c.got.Command != nil {
			command = c.got.Command.Text
		}
		if len(c.got.Reasons) != 1 || c.got.Reasons[0].Code != c.code || command != c.command || c.got.Text == "" {
			t.Errorf("%s: %+v, command %q", name, c.got, command)
		}
	}
	for name, u := range map[string]*contract.Unneeded{
		"a name with a command": RemoveFormula("x';id;'", "", nil),
		"an option":             RemoveFormula("--force", "", nil),
		"a tap with a command":  RemoveFormula("x", "a/b;id", nil),
		"not a version":         RemoveVoltaNode("/Users/ana/.volta/tools/image/node/lts", "", nil),
		"another folder":        RemoveVoltaNode("/Users/ana/24.24.0", "", nil),
		"a path that climbs":    RemoveVoltaNode("/Users/ana/x/../node/24.24.0", "", nil),
		"a relative path":       RemoveVoltaNode("node/24.24.0", "", nil),
	} {
		if u != nil {
			t.Errorf("%s: %+v", name, u)
		}
	}
}

func TestNewerRelease(t *testing.T) {
	installed := []string{"22.22.2", "24.9.0", "24.24.0", "24.25.1", "26.0.0"}
	for v, want := range map[string]string{"24.9.0": "24.25.1", "24.24.0": "24.25.1", "24.25.1": "", "22.22.2": ""} {
		if got := NewerRelease("Node", v, installed); got != want {
			t.Errorf("%s: %q, want %q", v, got, want)
		}
	}
}
