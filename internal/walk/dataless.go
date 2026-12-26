package walk

import (
	"io/fs"
	"os"
)

func dataless(e fs.DirEntry) bool {
	info, err := e.Info()
	return err == nil && datalessInfo(info)
}

// CloudOnly reports whether a file's content is only in iCloud.
func CloudOnly(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && datalessInfo(info)
}
