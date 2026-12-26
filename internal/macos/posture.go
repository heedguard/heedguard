// Package macos reads the posture of this Mac: rules C1
// to C7, from Apple's own tools, without administrator rights or Full Disk
// Access. It changes nothing; every fix is text.
package macos

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/reason"
)

// Mac posture rules.
const (
	RuleFileVault  = "C1"
	RuleFirewall   = "C2"
	RuleGatekeeper = "C3"
	RuleSIP        = "C4"
	RuleUpdates    = "C5"
	RuleSupported  = "C6" // evaluated with the advisories: SupportedCheck
	RuleSharing    = "C7"
)

// Run runs one of Apple's tools and returns its standard output; tests
// replace it with recorded outputs. Its error is the tool's failure.
var Run = func(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &out
	err := cmd.Run()
	if out.Len() > 1<<20 {
		return nil, fmt.Errorf("%s: output too large", name)
	}
	return out.Bytes(), err
}

// The tools, by absolute path.
const (
	fdesetup  = "/usr/bin/fdesetup"
	alf       = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	spctl     = "/usr/sbin/spctl"
	csrutil   = "/usr/bin/csrutil"
	defaults  = "/usr/bin/defaults"
	netstat   = "/usr/sbin/netstat"
	updates   = "/Library/Preferences/com.apple.SoftwareUpdate"
	managedSU = "/Library/Managed Preferences/com.apple.SoftwareUpdate"
)

// sharingJobs are the Sharing services of System Settings that launchd
// loads in the system domain only while they are on (measured on macOS
// 27.2.1; Remote Management turns Screen Sharing on too).
var sharingJobs = []struct{ name, job string }{
	{"Remote Login", "com.openssh.sshd"},
	{"Screen Sharing", "com.apple.screensharing"},
	{"File Sharing", "com.apple.smbd"},
}

// sharingPorts are those without such a job, by the TCP port they listen
// on when on.
var sharingPorts = map[int]string{
	548:  "File Sharing",
	631:  "Printer Sharing",
	3283: "Remote Management",
	3689: "Media Sharing",
}

const launchctl = "/bin/launchctl"

// Posture reads rules C1 to C5 and C7, and returns the Sharing services
// that are on: macOS counts as exposed while any is.
func Posture() (checks []inventory.Check, sharing []string) {
	checks = []inventory.Check{fileVault(), firewall(), gatekeeper(), sip(), autoUpdates()}
	c, sharing := sharingCheck()
	return append(checks, c), sharing
}

func unknown(c inventory.Check, err error) inventory.Check {
	c.SetErr(inventory.Unknown, err)
	return c
}

func out(name string, args ...string) (string, error) {
	b, err := Run(name, args...)
	if err != nil && len(b) == 0 {
		return "", reason.New("tool_unread", name[strings.LastIndexByte(name, '/')+1:], err.Error())
	}
	return string(b), nil
}

// C1: fdesetup status says "FileVault is On." (also while it encrypts).
func fileVault() inventory.Check {
	c := inventory.Check{Rule: RuleFileVault, Path: "System Settings › Privacy & Security › FileVault"}
	c.SetFix("fix_c1")
	s, err := out(fdesetup, "status")
	switch {
	case err != nil:
		return unknown(c, err)
	case strings.Contains(s, "Decryption in progress"):
		c.Set(inventory.Fail, "c1_turning_off")
	case strings.Contains(s, "FileVault is On."):
		c.State = inventory.Pass
	case strings.Contains(s, "FileVault is Off."):
		c.Set(inventory.Fail, "c1_off")
	default:
		return unknown(c, reason.New("tool_answer", "fdesetup"))
	}
	return c
}

// C2: the application firewall's global state is 1 or 2.
func firewall() inventory.Check {
	c := inventory.Check{Rule: RuleFirewall, Path: "System Settings › Network › Firewall"}
	c.SetFix("fix_c2")
	s, err := out(alf, "--getglobalstate")
	switch {
	case err != nil:
		return unknown(c, err)
	case strings.Contains(s, "(State = 1)"), strings.Contains(s, "(State = 2)"):
		c.State = inventory.Pass
	case strings.Contains(s, "(State = 0)"):
		c.Set(inventory.Fail, "c2_off")
	default:
		return unknown(c, reason.New("tool_answer", "socketfilterfw"))
	}
	return c
}

// C3: Gatekeeper's assessments are on.
func gatekeeper() inventory.Check {
	c := inventory.Check{Rule: RuleGatekeeper, Path: "System Settings › Privacy & Security › Security"}
	c.SetFix("fix_c3")
	s, err := out(spctl, "--status")
	switch {
	case err != nil:
		return unknown(c, err)
	case strings.Contains(s, "assessments enabled"):
		c.State = inventory.Pass
	case strings.Contains(s, "assessments disabled"):
		c.Set(inventory.Fail, "c3_off")
	default:
		return unknown(c, reason.New("tool_answer", "spctl"))
	}
	return c
}

// C4: System Integrity Protection is enabled, all of it.
func sip() inventory.Check {
	c := inventory.Check{Rule: RuleSIP, Path: "System Integrity Protection"}
	c.SetFix("fix_c4")
	s, err := out(csrutil, "status")
	switch {
	case err != nil:
		return unknown(c, err)
	case strings.Contains(s, "status: enabled."):
		c.State = inventory.Pass
	case strings.Contains(s, "status: disabled."):
		c.Set(inventory.Fail, "c4_off")
	case strings.Contains(s, "Custom Configuration"):
		c.Set(inventory.Fail, "c4_part")
	default:
		return unknown(c, reason.New("tool_answer", "csrutil"))
	}
	return c
}

// C5: checking for updates, installing security responses and system
// files, and installing macOS updates, all automatic. A managed setting
// wins over the user's; a missing key is Apple's default.
func autoUpdates() inventory.Check {
	c := inventory.Check{Rule: RuleUpdates, Path: "System Settings › General › Software Update › Automatic Updates"}
	c.SetFix("fix_c5")
	keys := []struct {
		key  string
		def  bool
		what string
		code string
	}{
		{"AutomaticCheckEnabled", true, "checking for updates", "c5_check"},
		{"CriticalUpdateInstall", true, "installing security responses and system files", "c5_responses"},
		{"AutomaticallyInstallMacOSUpdates", false, "installing macOS updates", "c5_install"},
	}
	var off []string
	for _, k := range keys {
		on, err := boolPref(k.key, k.def)
		if err != nil {
			return unknown(c, err)
		}
		if !on {
			off = append(off, k.what)
			c.DetailReasons = append(c.DetailReasons, reason.New(k.code).Reason)
		}
	}
	if len(off) == 0 {
		c.State = inventory.Pass
		return c
	}
	c.State, c.Detail = inventory.Fail, strings.Join(off, ", ")+" is not automatic"
	if len(off) > 1 {
		c.Detail = strings.Join(off, ", ") + " are not automatic"
	}
	return c
}

// boolPref reads a Software Update preference, the managed one first.
func boolPref(key string, def bool) (bool, error) {
	for _, domain := range []string{managedSU, updates} {
		b, err := Run(defaults, "read", domain, key)
		if err != nil {
			continue // not set there
		}
		switch strings.TrimSpace(string(b)) {
		case "1", "true", "YES":
			return true, nil
		case "0", "false", "NO":
			return false, nil
		default:
			return false, reason.New("setting_value", key)
		}
	}
	return def, nil
}

// sharingCheck is C7: a Sharing service is on. launchd says it for most;
// the sockets, from netstat, for the rest. Neither needs privileges, but
// a process started outside a terminal may see no Internet sockets at
// all (measured on macOS 27.2.1): then only launchd counts.
func sharingCheck() (inventory.Check, []string) {
	c := inventory.Check{Rule: RuleSharing, Path: "System Settings › General › Sharing"}
	on := map[string]bool{}
	for _, j := range sharingJobs {
		b, err := Run(launchctl, "print", "system/"+j.job)
		if err == nil && len(b) > 0 {
			on[j.name] = true
		}
	}
	if s, err := out(netstat, "-an"); err == nil {
		for name := range listening(s) {
			on[name] = true
		}
	}
	services := slices.Sorted(maps.Keys(on))
	if len(services) == 0 {
		c.State = inventory.Pass
		return c, nil
	}
	list := strings.Join(services, ", ")
	c.Set(inventory.Fail, "c7_on", list)
	if len(services) > 1 {
		c.Set(inventory.Fail, "c7_on_many", list)
	}
	c.SetFix("fix_c7", list)
	return c, services
}

// listening are the services of sharingPorts that listen on an address
// other than loopback, in netstat -an's output.
func listening(s string) map[string]bool {
	on := map[string]bool{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 6 || !strings.HasPrefix(f[0], "tcp") || f[5] != "LISTEN" {
			continue
		}
		i := strings.LastIndexByte(f[3], '.')
		if i < 0 {
			continue
		}
		host := f[3][:i]
		port, err := strconv.Atoi(f[3][i+1:])
		if err != nil || strings.HasPrefix(host, "127.") || host == "::1" || strings.HasSuffix(host, "%lo0") {
			continue
		}
		if name, ok := sharingPorts[port]; ok {
			on[name] = true
		}
	}
	return on
}

// SupportedCheck is C6: Apple gives security updates to the three newest
// major versions of macOS, so a Mac is supported while its major version
// is among the three newest in SOFA's feed. majors are the feed's; with
// none, or without the version, it cannot be verified.
func SupportedCheck(version string, majors []int) inventory.Check {
	c := inventory.Check{Rule: RuleSupported, Path: "System Settings › General › Software Update"}
	c.SetFix("fix_c6")
	major, err := strconv.Atoi(strings.SplitN(version, ".", 2)[0])
	switch {
	case version == "" || err != nil:
		return unknown(c, reason.New("c6_version"))
	case len(majors) == 0:
		return unknown(c, reason.New("c6_feed"))
	}
	m := slices.Clone(majors)
	slices.Sort(m)
	m = slices.Compact(m)
	if len(m) > 3 {
		m = m[len(m)-3:]
	}
	if major >= m[0] {
		c.State = inventory.Pass
		return c
	}
	c.Set(inventory.Fail, "c6_unsupported", strconv.Itoa(major), joinInts(m))
	return c
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ", ")
}
