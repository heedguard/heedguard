// Command heedguard is the engine and CLI.
package main

import (
	"os"

	"github.com/heedguard/heedguard/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
