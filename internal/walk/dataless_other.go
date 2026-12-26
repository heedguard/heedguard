//go:build !darwin

package walk

import "io/fs"

// datalessInfo is always false outside macOS: iCloud files are its own. The
// engine runs on Linux only in tests.
func datalessInfo(fs.FileInfo) bool { return false }
