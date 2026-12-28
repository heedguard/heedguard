package schedule

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/store"
)

func TestParsePower(t *testing.T) {
	cases := []struct {
		name, batt, settings string
		want                 Power
	}{
		{"laptop on mains", "Now drawing from 'AC Power'\n -InternalBattery-0 (id=23986275)\t100%; charged; 0:00 remaining present: true\n", " powermode            0\n",
			Power{Known: true, Percent: 100}},
		{"laptop on battery", "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t18%; discharging; 1:02 remaining present: true\n", " lowpowermode         0\n",
			Power{Known: true, OnBattery: true, Percent: 18}},
		{"low power mode", "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t64%; discharging; (no estimate) present: true\n", " powermode            1\n",
			Power{Known: true, OnBattery: true, Percent: 64, LowPower: true}},
		{"desktop", "Now drawing from 'AC Power'\n", "", Power{Known: true, Percent: -1}},
		{"nothing", "", "", Power{Percent: -1}},
	}
	for _, c := range cases {
		if got := ParsePower(c.batt, c.settings); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestDecide(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	cfg := contract.Config{Schedule: contract.Schedule{AdvisoriesOnPower: "2h", AdvisoriesOnBattery: "6h", Scan: "24h"}}
	mains := Power{Known: true, Percent: 100}
	battery := func(pct int) Power { return Power{Known: true, OnBattery: true, Percent: pct} }
	cases := []struct {
		name  string
		state contract.State
		power Power
		cfg   contract.Config
		want  Plan
	}{
		{"never run", contract.State{}, mains, cfg, Plan{Update: true, Scan: true}},
		{"nothing due", contract.State{LastUpdateAttemptAt: ago(time.Hour), LastScanAttemptAt: ago(time.Hour)}, mains, cfg, Plan{}},
		{"update due on mains", contract.State{LastUpdateAttemptAt: ago(2 * time.Hour), LastScanAttemptAt: ago(time.Hour)}, mains, cfg, Plan{Update: true}},
		{"not yet on battery", contract.State{LastUpdateAttemptAt: ago(3 * time.Hour), LastScanAttemptAt: ago(time.Hour)}, battery(80), cfg, Plan{}},
		{"due on battery", contract.State{LastUpdateAttemptAt: ago(6 * time.Hour), LastScanAttemptAt: ago(time.Hour)}, battery(80), cfg, Plan{Update: true}},
		{"scan due", contract.State{LastUpdateAttemptAt: ago(time.Hour), LastScanAttemptAt: ago(25 * time.Hour)}, mains, cfg, Plan{Scan: true}},
		{"scan by hand counts", contract.State{LastUpdateAttemptAt: ago(time.Hour), LastScanAttemptAt: ago(30 * time.Hour), LastScanAt: ago(time.Hour)}, mains, cfg, Plan{}},
		{"update by hand counts", contract.State{LastUpdateAttemptAt: ago(5 * time.Hour), LastUpdateAt: ago(time.Minute), LastScanAttemptAt: ago(time.Hour)}, mains, cfg, Plan{}},
		{"low battery", contract.State{LastUpdateAttemptAt: ago(time.Hour), LastScanAttemptAt: ago(25 * time.Hour)}, battery(19), cfg, Plan{Skipped: "battery at 19%"}},
		{"battery at 20", contract.State{LastUpdateAttemptAt: ago(time.Hour), LastScanAttemptAt: ago(25 * time.Hour)}, battery(20), cfg, Plan{Scan: true}},
		{"low power mode", contract.State{LastUpdateAttemptAt: ago(time.Hour), LastScanAttemptAt: ago(25 * time.Hour)}, Power{Known: true, OnBattery: true, Percent: 90, LowPower: true}, cfg, Plan{Skipped: "low power mode"}},
		{"low power on mains still scans", contract.State{LastUpdateAttemptAt: ago(time.Hour), LastScanAttemptAt: ago(25 * time.Hour)}, Power{Known: true, Percent: 90, LowPower: true}, cfg, Plan{Scan: true}},
		{"unknown power is mains", contract.State{LastUpdateAttemptAt: ago(2 * time.Hour), LastScanAttemptAt: ago(25 * time.Hour)}, Power{Percent: -1}, cfg, Plan{Update: true, Scan: true}},
		{"clock went back", contract.State{LastUpdateAttemptAt: ago(-time.Hour), LastScanAttemptAt: ago(time.Hour)}, mains, cfg, Plan{Update: true}},
		{"bad config uses defaults", contract.State{LastUpdateAttemptAt: ago(2 * time.Hour), LastScanAttemptAt: ago(23 * time.Hour)}, mains, contract.Config{}, Plan{Update: true}},
		{"custom schedule", contract.State{LastUpdateAttemptAt: ago(31 * time.Minute), LastScanAttemptAt: ago(2 * time.Hour)}, mains,
			contract.Config{Schedule: contract.Schedule{AdvisoriesOnPower: "30m", Scan: "1h"}}, Plan{Update: true, Scan: true}},
	}
	for _, c := range cases {
		if got := Decide(c.cfg, c.state, c.power, now); got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
}

// phase1Plist is what the beta's `heedguard schedule install` wrote.
func phase1Plist(program string) []byte {
	return []byte(`<plist version="1.0"><dict>
  <key>Label</key><string>dev.heedguard.engine</string>
  <key>ProgramArguments</key>
  <array>
    <string>` + program + `</string>
    <string>run</string>
  </array>
</dict></plist>
`)
}

func TestAgent(t *testing.T) {
	home := t.TempDir()
	var calls []string
	loaded := true
	a := &Agent{Home: home, UID: 501, Launchctl: func(args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "bootout":
			loaded = false
		case "print":
			if loaded {
				return []byte("\tstate = not running\n\tlast exit code = 0\n"), nil
			}
			return []byte("Could not find service"), exec.ErrNotFound
		}
		return nil, nil
	}}
	os.MkdirAll(filepath.Dir(a.PlistPath()), 0o755)
	os.WriteFile(a.PlistPath(), phase1Plist("/bin/ls"), 0o644)
	if s := a.Status(); !s.Installed || !s.Loaded || s.Program != "/bin/ls" || s.LastExit != "0" {
		t.Errorf("installed: %+v", s)
	}
	calls = nil
	if err := a.Uninstall(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(calls, "|"); got != "bootout gui/501/dev.heedguard.engine" {
		t.Errorf("launchctl calls: %s", got)
	}
	if s := a.Status(); s.Installed || s.Loaded {
		t.Errorf("after uninstall: %+v", s)
	}
	if err := a.Uninstall(); err != nil {
		t.Errorf("second uninstall: %v", err)
	}
}

func TestTrimErrLog(t *testing.T) {
	a := &Agent{Home: t.TempDir()}
	os.MkdirAll(filepath.Dir(a.ErrLog()), 0o700)
	os.WriteFile(a.ErrLog(), make([]byte, ErrLogMax+1), 0o600)
	a.TrimErrLog()
	if fi, _ := os.Stat(a.ErrLog()); fi.Size() != 0 {
		t.Errorf("size %d after trimming", fi.Size())
	}
}

func TestMarkAttempt(t *testing.T) {
	dir := t.TempDir()
	st, _ := store.New(store.Paths{Data: filepath.Join(dir, "d"), Config: filepath.Join(dir, "d"), Cache: filepath.Join(dir, "c")})
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	if err := MarkAttempt(st, "update", now); err != nil {
		t.Fatal(err)
	}
	if err := MarkAttempt(st, "scan", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var s contract.State
	if err := st.ReadJSON(store.StateFile, contract.KindState, &s); err != nil {
		t.Fatal(err)
	}
	if !s.LastUpdateAttemptAt.Equal(now) || !s.LastScanAttemptAt.Equal(now.Add(time.Minute)) || s.Identities == nil {
		t.Errorf("state: %+v", s)
	}
	if MarkAttempt(st, "other", now) == nil {
		t.Error("unknown task accepted")
	}
}

func TestLook(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	mains := Power{Known: true, Percent: 100}
	battery := Power{Known: true, OnBattery: true, Percent: 80}
	for _, c := range []struct {
		name string
		p    Power
		ago  time.Duration
		want bool
	}{
		{"power", mains, 0, true},
		{"power source unknown", Power{Percent: -1}, 0, true},
		{"low power mode on power", Power{Known: true, LowPower: true, Percent: 100}, 0, true},
		{"battery, too soon", battery, 12 * time.Minute, false},
		{"battery", battery, 15*time.Minute - time.Second, true},
		{"battery, clock that went back", battery, -time.Hour, true},
		{"battery low", Power{Known: true, OnBattery: true, Percent: 19}, time.Hour, false},
		{"low power mode", Power{Known: true, OnBattery: true, Percent: 80, LowPower: true}, time.Hour, false},
	} {
		if got := Look(c.p, now.Add(-c.ago), now); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
