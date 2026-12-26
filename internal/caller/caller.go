// Package caller tells whether the engine was started by the HeedGuard app.
// Confirming a mute of a malicious package or a
// KEV advisory is the app's: a flag or an environment variable could come
// from any process of the user, the malicious package included. What
// cannot is the code signature of the parent process.
package caller

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// TeamID is the Apple team that signs the app. A build signed by another
// team sets it with -ldflags -X.
var TeamID = "9DRW3GY233"

// AppID is the app's bundle identifier, its signing identifier too.
const AppID = "dev.heedguard.app"

// Requirement is the code requirement the parent must satisfy.
func Requirement() string {
	return `anchor apple generic and identifier "` + AppID + `" and certificate leaf[subject.OU] = "` + TeamID + `"`
}

// verify checks a running process against the requirement: codesign with
// a PID checks the code that process runs, not a file on disk, which could
// have been replaced since it started.
var verify = func(pid int) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "-R="+Requirement(), strconv.Itoa(pid)).Run() == nil
}

var parent = os.Getppid

// FromApp reports whether the parent process is the signed app. A parent
// that exits during the check would leave its PID free for another
// process; while this one lives, its parent's PID changes to launchd's
// instead, so the same PID before and after means the same process. It does
// not mean the same program: a process of the user can start the engine and
// then become the signed app with exec. That is a known limit: such a
// process can edit the decisions too, though the app notices that one.
func FromApp() bool {
	p := parent()
	if p <= 1 {
		return false
	}
	ok := verify(p)
	return ok && parent() == p
}
