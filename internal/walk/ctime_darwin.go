package walk

import (
	"io/fs"
	"syscall"
)

// changeTimeOf is a file's ctime in nanoseconds. Unlike its modification
// time, no program can set it.
func changeTimeOf(info fs.FileInfo) int64 {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return st.Ctimespec.Nano()
}
