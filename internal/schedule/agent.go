package schedule

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

// Label is the label of the LaunchAgent that the command-line version of
// the command-line beta installed. The app registers its own agent from the bundle and
// removes this one; nothing installs it any more.
const Label = "dev.heedguard.engine"

// ErrLogMax is the size past which the run empties its error log, which
// launchd only ever appends to.
const ErrLogMax = 1 << 20

// Agent inspects and removes the LaunchAgent of the command-line beta. Its fields are seams for
// the tests.
type Agent struct {
	Home      string
	UID       int
	Launchctl func(args ...string) ([]byte, error)
}

// NewAgent is the agent of the running user.
func NewAgent() (*Agent, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return &Agent{Home: home, UID: os.Getuid(), Launchctl: func(args ...string) ([]byte, error) {
		return exec.Command("/bin/launchctl", args...).CombinedOutput()
	}}, nil
}

// PlistPath is where the agent's definition lives.
func (a *Agent) PlistPath() string {
	return filepath.Join(a.Home, "Library", "LaunchAgents", Label+".plist")
}

// ErrLog is where launchd writes the engine's stderr.
func (a *Agent) ErrLog() string {
	return filepath.Join(a.Home, "Library", "Logs", "HeedGuard", "engine.err.log")
}

func (a *Agent) target() string { return "gui/" + strconv.Itoa(a.UID) }

// Uninstall unloads the agent and removes its definition. Doing it twice
// is not an error.
func (a *Agent) Uninstall() error {
	a.Launchctl("bootout", a.target()+"/"+Label)
	if err := os.Remove(a.PlistPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// AgentStatus is what Status finds.
type AgentStatus struct {
	Installed bool   // the definition exists
	Program   string // the engine it runs
	Loaded    bool   // launchd has it
	LastExit  string // launchd's "last exit code", when it ran
}

// Status reads the definition and asks launchd.
func (a *Agent) Status() AgentStatus {
	var s AgentStatus
	if b, err := os.ReadFile(a.PlistPath()); err == nil {
		s.Installed = true
		if _, rest, ok := bytes.Cut(b, []byte("<array>")); ok {
			if _, v, ok := bytes.Cut(rest, []byte("<string>")); ok {
				if prog, _, ok := bytes.Cut(v, []byte("</string>")); ok {
					s.Program = string(prog)
				}
			}
		}
	}
	out, err := a.Launchctl("print", a.target()+"/"+Label)
	if err == nil {
		s.Loaded = true
		for _, line := range strings.Split(string(out), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "last exit code = "); ok {
				s.LastExit = v
			}
		}
	}
	return s
}

// TrimErrLog empties the error log once it passes ErrLogMax.
func (a *Agent) TrimErrLog() {
	if fi, err := os.Stat(a.ErrLog()); err == nil && fi.Size() > ErrLogMax {
		os.Truncate(a.ErrLog(), 0)
	}
}

// MarkAttempt records that a scheduled run tried a task ("update" or
// "scan") at now. It takes the lock.
func MarkAttempt(st *store.Store, task string, now time.Time) error {
	if err := st.Lock(); err != nil {
		return err
	}
	defer st.Unlock()
	if _, err := st.Migrate(store.StateFile, contract.KindState); err != nil {
		return err
	}
	var s contract.State
	switch err := st.ReadJSON(store.StateFile, contract.KindState, &s); {
	case errors.Is(err, os.ErrNotExist):
		s.Header = contract.Header{Kind: contract.KindState, SchemaVersion: contract.Versions[contract.KindState]}
		s.Identities, s.AdvisoryWatermarks = []contract.Identity{}, []contract.Watermark{}
	case err != nil:
		return err
	}
	t := now.UTC()
	switch task {
	case "update":
		s.LastUpdateAttemptAt = &t
	case "scan":
		s.LastScanAttemptAt = &t
	default:
		return fmt.Errorf("unknown task %q", task)
	}
	return st.WriteJSON(store.StateFile, s)
}
