package walk

import (
	"io/fs"
	"syscall"
	"testing"
)

type fakeInfo struct {
	fs.FileInfo
	flags uint32
}

func (f fakeInfo) Sys() any { return &syscall.Stat_t{Flags: f.flags} }

func TestDataless(t *testing.T) {
	if !datalessInfo(fakeInfo{flags: sfDataless | 0x20}) || datalessInfo(fakeInfo{flags: 0x20}) {
		t.Fatal("SF_DATALESS")
	}
}
