package cli

import (
	"fmt"
	"io"
	"regexp"
	"slices"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
)

var findingID = regexp.MustCompile(`^F-[0-9A-Z]{4,24}$`)

// maxSent bounds the findings of one group in the log.
const maxSent = 1000

// sentTargets: where "Send to Claude" put a finding: a session
// of the desktop app, one in the terminal, or the clipboard.
var sentTargets = map[string]bool{"desktop": true, "cli": true, "clipboard": true}

// logSent appends that "Send to Claude" was used: the app does not write
// the engine's files. It logs only the finding's ID, or
// those of a group, and where it went, never the message.
func logSent(args []string, stdout, stderr io.Writer) int {
	n := len(args) - 1
	if n < 1 || n > maxSent || !sentTargets[args[n]] || slices.ContainsFunc(args[:n], func(id string) bool { return !findingID.MatchString(id) }) {
		fmt.Fprintln(stderr, "usage: heedguard log sent-to-claude F-ID... desktop|cli|clipboard")
		return ExitError
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "heedguard log:", err)
		return ExitError
	}
	st, err := openStore()
	if err != nil {
		return fail(err)
	}
	if err := st.Lock(); err != nil {
		return fail(err)
	}
	defer st.Unlock()
	now := clock()
	line := contract.Activity{
		Header: contract.Header{Kind: contract.KindActivity, SchemaVersion: contract.Versions[contract.KindActivity]},
		At:     now.UTC(), Run: advisories.RunID(now), Type: "claude", Detail: args[n],
	}
	if n == 1 {
		line.Finding = args[0]
	} else {
		line.Findings = args[:n]
	}
	if err := st.AppendActivity(now.Local().Format("2006-01-02"), line); err != nil {
		return fail(err)
	}
	return ExitOK
}
