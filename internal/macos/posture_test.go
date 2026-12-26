package macos

import (
	"errors"
	"strings"
	"testing"

	"github.com/heedguard/heedguard/internal/inventory"
)

// Outputs recorded on a real Mac, macOS 27.2.1, on 2026-12-12.
const (
	netstatOut = `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  192.168.5.164.53294    149.154.166.110.443    ESTABLISHED
tcp6       0      0  fe80::831:51ff:f.54704 *.*                    LISTEN
tcp4       0      0  *.5900                 *.*                    LISTEN
tcp4       0      0  127.0.0.1.631          *.*                    LISTEN
tcp46      0      0  *.3306                 *.*                    LISTEN
udp4       0      0  *.3283                 *.*
`
	screensharing = "system/com.apple.screensharing = {\n\tactive count = 0\n\tstate = not running\n}\n"
)

// recorded answers each command line with its output; a missing one
// fails as launchctl does for a job that is not loaded (exit 113).
type recorded map[string]string

func (r recorded) run(name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	if out, ok := r[line]; ok {
		return []byte(out), nil
	}
	return nil, errors.New("exit status 113")
}

func recordedMac() recorded {
	return recorded{
		fdesetup + " status":      "FileVault is On.\n",
		alf + " --getglobalstate": "Firewall is disabled. (State = 0)\n",
		spctl + " --status":       "assessments enabled\n",
		csrutil + " status":       "System Integrity Protection status: enabled.\n",
		defaults + " read " + updates + " CriticalUpdateInstall":            "1\n",
		defaults + " read " + updates + " AutomaticallyInstallMacOSUpdates": "1\n",
		netstat + " -an": netstatOut,
		launchctl + " print system/com.apple.screensharing": screensharing,
	}
}

func TestPosture(t *testing.T) {
	old := Run
	t.Cleanup(func() { Run = old })
	type tc struct {
		name   string
		change func(recorded)
		rule   string
		state  string
		detail string
	}
	set := func(k, v string) func(recorded) { return func(r recorded) { r[k] = v } }
	drop := func(k string) func(recorded) { return func(r recorded) { delete(r, k) } }
	none := func(recorded) {}
	cases := []tc{
		{"filevault on", none, RuleFileVault, inventory.Pass, ""},
		{"filevault off", set(fdesetup+" status", "FileVault is Off.\n"), RuleFileVault, inventory.Fail, "off"},
		{"filevault decrypting", set(fdesetup+" status", "FileVault is On.\nDecryption in progress: Percent completed = 12\n"), RuleFileVault, inventory.Fail, "turned off"},
		{"filevault unreadable", drop(fdesetup + " status"), RuleFileVault, inventory.Unknown, "fdesetup"},
		{"filevault odd", set(fdesetup+" status", "?\n"), RuleFileVault, inventory.Unknown, "unknown answer"},

		{"firewall off", none, RuleFirewall, inventory.Fail, "off"},
		{"firewall on", set(alf+" --getglobalstate", "Firewall is enabled. (State = 1)\n"), RuleFirewall, inventory.Pass, ""},
		{"firewall essential", set(alf+" --getglobalstate", "Firewall is blocking all non-essential traffic. (State = 2)\n"), RuleFirewall, inventory.Pass, ""},
		{"firewall unreadable", drop(alf + " --getglobalstate"), RuleFirewall, inventory.Unknown, "socketfilterfw"},

		{"gatekeeper on", none, RuleGatekeeper, inventory.Pass, ""},
		{"gatekeeper off", set(spctl+" --status", "assessments disabled\n"), RuleGatekeeper, inventory.Fail, "does not check"},
		{"gatekeeper unreadable", drop(spctl + " --status"), RuleGatekeeper, inventory.Unknown, "spctl"},

		{"sip on", none, RuleSIP, inventory.Pass, ""},
		{"sip off", set(csrutil+" status", "System Integrity Protection status: disabled.\n"), RuleSIP, inventory.Fail, "is off"},
		{"sip custom", set(csrutil+" status", "System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tFilesystem Protections: disabled\n"), RuleSIP, inventory.Fail, "part of"},
		{"sip unreadable", drop(csrutil + " status"), RuleSIP, inventory.Unknown, "csrutil"},

		// The check key is missing on that Mac: Apple's default is on.
		{"updates on", none, RuleUpdates, inventory.Pass, ""},
		{"macOS updates off", set(defaults+" read "+updates+" AutomaticallyInstallMacOSUpdates", "0\n"), RuleUpdates, inventory.Fail, "installing macOS updates is not automatic"},
		{"macOS updates unset", drop(defaults + " read " + updates + " AutomaticallyInstallMacOSUpdates"), RuleUpdates, inventory.Fail, "installing macOS updates"},
		{"check and responses off", func(r recorded) {
			r[defaults+" read "+updates+" AutomaticCheckEnabled"] = "0\n"
			r[defaults+" read "+updates+" CriticalUpdateInstall"] = "0\n"
		}, RuleUpdates, inventory.Fail, "checking for updates, installing security responses and system files are"},
		{"managed wins", set(defaults+" read "+managedSU+" AutomaticallyInstallMacOSUpdates", "0\n"), RuleUpdates, inventory.Fail, "macOS updates"},
		{"updates odd", set(defaults+" read "+updates+" CriticalUpdateInstall", "maybe\n"), RuleUpdates, inventory.Unknown, "unknown value"},

		{"screen sharing", none, RuleSharing, inventory.Fail, "Screen Sharing is on"},
		{"nothing shared", drop(launchctl + " print system/com.apple.screensharing"), RuleSharing, inventory.Pass, ""},
		{"remote login and printers", func(r recorded) {
			r[launchctl+" print system/com.openssh.sshd"] = "system/com.openssh.sshd = {\n}\n"
			r[netstat+" -an"] = strings.Replace(netstatOut, "127.0.0.1.631 ", "*.631         ", 1)
		}, RuleSharing, inventory.Fail, "Printer Sharing, Remote Login, Screen Sharing are on"},
		{"no sockets", func(r recorded) {
			delete(r, netstat+" -an")
			delete(r, launchctl+" print system/com.apple.screensharing")
		}, RuleSharing, inventory.Pass, ""},
	}
	for _, c := range cases {
		r := recordedMac()
		c.change(r)
		Run = r.run
		checks, sharing := Posture()
		var got inventory.Check
		for _, ch := range checks {
			if ch.Rule == c.rule {
				got = ch
			}
		}
		if got.State != c.state || !strings.Contains(got.Detail, c.detail) {
			t.Errorf("%s: %s %s %q, want %s with %q", c.name, got.Rule, got.State, got.Detail, c.state, c.detail)
		}
		if got.State == inventory.Fail && got.Fix == "" {
			t.Errorf("%s: no fix", c.name)
		}
		if c.rule == RuleSharing && (got.State == inventory.Fail) != (len(sharing) > 0) {
			t.Errorf("%s: sharing %v", c.name, sharing)
		}
	}
}

func TestSupportedCheck(t *testing.T) {
	feed := []int{27, 27, 26, 15, 14, 13, 12} // SOFA's majors, 2026-12-12
	for _, c := range []struct {
		version string
		majors  []int
		state   string
		detail  string
	}{
		{"27.2.1", feed, inventory.Pass, ""},
		{"15.8.3", feed, inventory.Pass, ""},
		{"14.8.9", feed, inventory.Fail, "macOS 14 no longer gets security updates (the supported versions are 15, 26, 27)"},
		{"28.0", feed, inventory.Pass, ""}, // newer than the feed
		{"27.2.1", nil, inventory.Unknown, "heedguard update"},
		{"", feed, inventory.Unknown, "not known"},
		{"x", feed, inventory.Unknown, "not known"},
	} {
		got := SupportedCheck(c.version, c.majors)
		if got.Rule != RuleSupported || got.State != c.state || !strings.Contains(got.Detail, c.detail) {
			t.Errorf("%s %v: %+v", c.version, c.majors, got)
		}
	}
}
