package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/heedguard/heedguard/internal/findings"
	"github.com/heedguard/heedguard/internal/status"
)

// statusCmd prints the state and returns its exit code:
// 0 nothing to act on, 1 warnings, 2 urgent, 3 error, 4 stale or no scan,
// 5 (with --strict) something not verifiable. It only reads.
func statusCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print findings.json, with stale set when the data is out of date")
	strict := fs.Bool("strict", false, "exit 5 when something could not be verified and nothing else applies")
	if err := fs.Parse(args); err != nil {
		return status.Error
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: heedguard status [--json] [--strict]")
		return status.Error
	}
	st, err := openStore()
	if err != nil {
		fmt.Fprintln(stderr, "heedguard status:", err)
		return status.Error
	}
	f, err := findings.Read(st)
	if err != nil {
		fmt.Fprintln(stderr, "heedguard status:", err)
		return status.Error
	}
	now := clock()
	code := status.Code(f, now, *strict)
	if *asJSON {
		if f == nil {
			// No scan yet: no document to print; the code says so.
			fmt.Fprintln(stderr, "heedguard status: no scan yet")
			return code
		}
		f.Stale = status.IsStale(f, now)
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(f); err != nil {
			fmt.Fprintln(stderr, "heedguard status:", err)
			return status.Error
		}
		return code
	}
	home, _ := os.UserHomeDir()
	status.Print(stdout, f, now, home)
	return code
}
