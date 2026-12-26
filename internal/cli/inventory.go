package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/version"
	"github.com/heedguard/heedguard/internal/walk"
)

// Seams for tests: where the collectors look and what host they report.
var (
	inventoryEnv  = inventory.DefaultEnv
	inventoryHost = inventory.HostInfo
)

// inventoryCmd lists what is installed. It downloads nothing,
// matches nothing and writes no state: on a server, the Mac reads its
// --json output over SSH. The folders given are walked for lockfiles.
func inventoryCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: heedguard inventory [--json] [folder ...]\n\nLists installed software and, in the folders given, the packages of their lockfiles.")
		fs.PrintDefaults()
	}
	asJSON := fs.Bool("json", false, "print the inventory document (docs/file-formats.md)")
	if err := fs.Parse(args); err != nil {
		return ExitError
	}
	var roots []walk.Root
	for _, a := range fs.Args() {
		p, err := filepath.Abs(a)
		if err == nil {
			var fi os.FileInfo
			if fi, err = os.Stat(p); err == nil && !fi.IsDir() {
				err = fmt.Errorf("not a folder")
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "heedguard inventory: %s: %v\n", a, err)
			return ExitError
		}
		roots = append(roots, walk.Root{Path: p})
	}
	env, err := inventoryEnv()
	if err != nil {
		fmt.Fprintln(stderr, "heedguard inventory:", err)
		return ExitError
	}

	cs := append(inventory.Collectors(), inventory.Installed{})
	var walkErrs []string
	if len(roots) > 0 {
		w := walk.Walk(roots, walk.Options{Now: clock()})
		walkErrs = w.Errors
		cs = append(cs, inventory.Lockfiles{Files: w.Candidates})
	}
	r := inventory.Collect(env, cs)
	for _, rt := range roots {
		r.Roots = append(r.Roots, inventory.Root{Source: "lockfiles", Path: rt.Path})
	}
	r.Errors = append(r.Errors, walkErrs...)
	doc := inventory.Document(r, inventory.DocOptions{EngineVersion: version.Version, Now: clock(), Host: inventoryHost()})

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", " ")
		if err := enc.Encode(doc); err != nil {
			fmt.Fprintln(stderr, "heedguard inventory:", err)
			return ExitError
		}
		return ExitOK
	}

	host := doc.Host.Name
	if host == "" {
		host = "this machine"
	}
	fmt.Fprintf(stdout, "%s · %s %s · %s\n\n", host, doc.Host.OS.Name, doc.Host.OS.Version, doc.Host.Arch)
	count := map[string]int{}
	for _, p := range doc.Packages {
		count[p.Ecosystem]++
	}
	ecos := make([]string, 0, len(count))
	for e := range count {
		ecos = append(ecos, e)
	}
	sort.Strings(ecos)
	for _, e := range ecos {
		fmt.Fprintf(stdout, "  %-16s %6d\n", e, count[e])
	}
	fmt.Fprintf(stdout, "\n%d packages in %d places looked at", len(doc.Packages), len(doc.Roots))
	if n := len(doc.Rejected); n > 0 {
		fmt.Fprintf(stdout, "; %d refused (see --json)", n)
	}
	fmt.Fprintln(stdout)
	for _, e := range doc.Errors {
		fmt.Fprintln(stderr, "heedguard inventory:", strings.TrimSpace(e))
	}
	return ExitOK
}
