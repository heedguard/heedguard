package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/activity"
	"github.com/heedguard/heedguard/internal/wrap"
)

// logCmd shows the activity log: one line per run, or every
// line as stored with --json. It only reads.
func logCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "sent-to-claude" {
		return logSent(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: heedguard log [--since YYYY-MM-DD|7d|12h] [--json]\n       heedguard log sent-to-claude F-ID... desktop|cli|clipboard")
		fs.PrintDefaults()
	}
	sinceFlag := fs.String("since", "7d", "first day (YYYY-MM-DD, local time) or how far back (7d, 12h)")
	asJSON := fs.Bool("json", false, "print the log lines as stored, one JSON object per line")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return ExitError
	}
	now := clock()
	since, err := parseSince(*sinceFlag, now)
	if err != nil {
		fmt.Fprintln(stderr, "heedguard log:", err)
		return ExitError
	}
	st, err := openStore()
	if err != nil {
		fmt.Fprintln(stderr, "heedguard log:", err)
		return ExitError
	}
	runs, bad, err := activity.Read(st, since)
	if err != nil {
		fmt.Fprintln(stderr, "heedguard log:", err)
		return ExitError
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		for _, r := range runs {
			for _, l := range r.Lines {
				if err := enc.Encode(l); err != nil {
					fmt.Fprintln(stderr, "heedguard log:", err)
					return ExitError
				}
			}
		}
	} else {
		if len(runs) == 0 {
			fmt.Fprintf(stdout, "Nothing logged since %s.\n", since.Local().Format("2006-01-02 15:04"))
		}
		for _, r := range runs {
			fmt.Fprint(stdout, wrap.Text(r.At.Local().Format("2006-01-02 15:04")+"  ", activity.Summary(r), 18))
		}
	}
	if bad > 0 {
		fmt.Fprintf(stderr, "heedguard log: %d lines left out: not activity lines this version reads\n", bad)
	}
	return ExitOK
}

// parseSince reads a date (local midnight) or a span back from now in days
// or hours.
func parseSince(s string, now time.Time) (time.Time, error) {
	if t, err := time.ParseInLocation("2006-01-02", s, time.Local); err == nil {
		return t, nil
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		if d, err := strconv.Atoi(n); err == nil && d >= 0 && d <= 3650 {
			return now.AddDate(0, 0, -d), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return now.Add(-d), nil
	}
	return time.Time{}, fmt.Errorf("--since %q: use YYYY-MM-DD, 7d or 12h", s)
}
