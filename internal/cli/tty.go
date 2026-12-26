package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// isTerminal reports whether f is a real terminal. Being a character device
// is not enough: /dev/null is one too.
func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), getTermios)
	return err == nil
}
