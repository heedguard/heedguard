// Package schedule decides what an unattended run does (three
// rhythms, and the engine, not launchd, tells power from battery) and
// removes the LaunchAgent of the command-line beta, which woke the engine before the app
// registered its own.
package schedule

import (
	"bufio"
	"strconv"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
)

// Power is what pmset says about the power source.
type Power struct {
	Known     bool // pmset answered
	OnBattery bool
	Percent   int // -1 when there is no battery
	LowPower  bool
}

// ParsePower reads the output of `pmset -g batt` and `pmset -g`.
func ParsePower(batt, settings string) Power {
	p := Power{Percent: -1}
	sc := bufio.NewScanner(strings.NewReader(batt))
	for sc.Scan() {
		line := sc.Text()
		if rest, ok := strings.CutPrefix(line, "Now drawing from '"); ok {
			p.Known = true
			p.OnBattery = strings.HasPrefix(rest, "Battery Power")
		}
		if strings.Contains(line, "InternalBattery") {
			for _, f := range strings.Fields(strings.ReplaceAll(line, ";", " ")) {
				if n, ok := strings.CutSuffix(f, "%"); ok {
					if v, err := strconv.Atoi(n); err == nil && v >= 0 && v <= 100 {
						p.Percent = v
					}
				}
			}
		}
	}
	sc = bufio.NewScanner(strings.NewReader(settings))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// lowpowermode 1 on older systems; powermode 1 (low) on newer ones.
		if len(f) == 2 && (f[0] == "lowpowermode" || f[0] == "powermode") && f[1] == "1" {
			p.LowPower = true
		}
	}
	return p
}

// MinBattery is the battery level under which no full scan starts.
const MinBattery = 20

// BatteryLook is how often changes are looked for on battery. On power, every
// run does.
const BatteryLook = 15 * time.Minute

// lookSlack is how early a run may come and still count as on time.
const lookSlack = 30 * time.Second

// spare says why the power source leaves no room for reading this Mac, or "".
func (p Power) spare() string {
	switch {
	case p.OnBattery && p.LowPower:
		return "low power mode"
	case p.OnBattery && p.Percent >= 0 && p.Percent < MinBattery:
		return "battery at " + strconv.Itoa(p.Percent) + "%"
	}
	return ""
}

// Look says whether to look now for new and changed lockfiles, last looked
// for at last.
func Look(p Power, last, now time.Time) bool {
	if p.spare() != "" {
		return false
	}
	return !p.OnBattery || now.Before(last) || now.Sub(last) >= BatteryLook-lookSlack
}

// AskAgain is the least time between two downloads of an ecosystem's
// advisories because of new packages. OSV publishes every 15 minutes.
const AskAgain = 15 * time.Minute

// Wanted are the ecosystems with new packages whose advisories are to be
// asked for now, without waiting for the next update.
func Wanted(s contract.State, p Power, now time.Time) []string {
	if p.spare() != "" {
		return nil
	}
	var out []string
	for _, eco := range s.AdvisoriesWanted {
		at, ok := s.AdvisoriesAskedAt[eco]
		if !ok || now.Before(at) || now.Sub(at) >= AskAgain-lookSlack {
			out = append(out, eco)
		}
	}
	return out
}

// RescanAfter is how long after the last try a scan is repeated because there
// is nothing to compare this Mac with. If saving that fails every time, it
// must not become a scan on every run.
const RescanAfter = time.Hour

// Rescan says whether to scan for that reason.
func Rescan(s contract.State, p Power, now time.Time) bool {
	last := latest(s.LastScanAttemptAt, s.LastScanAt)
	return p.spare() == "" && (last == nil || now.Before(*last) || now.Sub(*last) >= RescanAfter)
}

// Plan is what a run does, and why it skips what it skips.
type Plan struct {
	Update, Scan bool
	// Skipped says why a due scan does not run now.
	Skipped string
}

// Intervals of a configuration, with the defaults for what is missing or
// unreadable.
func intervals(c contract.Config) (power, battery, scan time.Duration) {
	d := func(s string, def time.Duration) time.Duration {
		if v, err := time.ParseDuration(s); err == nil && v > 0 {
			return v
		}
		return def
	}
	return d(c.Schedule.AdvisoriesOnPower, 2*time.Hour), d(c.Schedule.AdvisoriesOnBattery, 6*time.Hour), d(c.Schedule.Scan, 24*time.Hour)
}

// latest is the later of two times; a run by hand counts like a scheduled
// one.
func latest(a, b *time.Time) *time.Time {
	if a == nil || (b != nil && b.After(*a)) {
		return b
	}
	return a
}

// Decide says what is due at now. A task is due when it was never tried or
// its interval passed since the last try, successful or not, so that a
// failing source is retried at the same pace and not every wake-up. An
// unknown power source counts as mains power.
func Decide(c contract.Config, s contract.State, p Power, now time.Time) Plan {
	onPower, onBattery, every := intervals(c)
	due := func(last *time.Time, d time.Duration) bool {
		// A clock that went back makes it due as well.
		return last == nil || now.Sub(*last) >= d || now.Before(*last)
	}
	var plan Plan
	upd := onPower
	if p.OnBattery {
		upd = onBattery
	}
	plan.Update = due(latest(s.LastUpdateAttemptAt, s.LastUpdateAt), upd)
	if due(latest(s.LastScanAttemptAt, s.LastScanAt), every) {
		plan.Skipped = p.spare()
		plan.Scan = plan.Skipped == ""
	}
	return plan
}
