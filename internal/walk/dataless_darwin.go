package walk

import (
	"io/fs"
	"syscall"
)

// sfDataless is SF_DATALESS of <sys/stat.h>: the file's content is not on
// disk, only in iCloud, and reading it would download it.
const sfDataless = 0x40000000

func datalessInfo(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Flags&sfDataless != 0
}
