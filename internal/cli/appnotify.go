package cli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// errNoApp: the engine is not running from inside HeedGuard.app.
var errNoApp = errors.New("not inside HeedGuard.app")

// appNotify runs the app's executable with a notification flag. Inside
// the bundle the app posts the notification, with its name and in the
// user's language, then quits, even when its window is closed.
// Outside a bundle it returns errNoApp.
var appNotify = func(args ...string) error {
	app := bundledApp()
	if app == "" {
		return errNoApp
	}
	// launchd ends the job's processes when the engine exits: wait, but
	// not for ever.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, app, args...).Run()
}

// bundledApp is HeedGuard.app's executable when this engine is the one in
// its Contents/MacOS, also through the CLI's symlink; "" otherwise.
func bundledApp() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return ""
	}
	dir := filepath.Dir(exe)
	if filepath.Base(dir) != "MacOS" || !strings.HasSuffix(filepath.Dir(filepath.Dir(dir)), ".app") {
		return ""
	}
	app := filepath.Join(dir, "HeedGuardApp")
	if fi, err := os.Stat(app); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	return app
}

// notifyUrgent lets the app notify the urgent findings it has not yet
// notified, after a command that may have written findings.json. Without
// the app there is no notification: the CLI's exit code says it.
func notifyUrgent(code int) int {
	_ = appNotify("--notify")
	return code
}
