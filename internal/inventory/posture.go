package inventory

// Posture of a server: rules S1 to S7, evaluated on
// this Mac from fixed reads that need no root. Each rule passes, fails or
// cannot be verified; nothing the server sends is trusted.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/reason"
)

// Check is one rule's result on a server.
type Check struct {
	Rule  string `json:"rule"`  // S1 … S7
	State string `json:"state"` // pass, fail, unknown
	Path  string `json:"path,omitempty"`
	// Fix is the text of the fix, shown, never run.
	Fix string `json:"fix,omitempty"`
	// Detail says what failed, or why it could not be verified.
	Detail string `json:"detail,omitempty"`
	// FixReason and DetailReasons are Fix and Detail in codes.
	FixReason     contract.Reason   `json:"fix_reason,omitzero"`
	DetailReasons []contract.Reason `json:"detail_reasons,omitempty"`
}

// SetFix sets the text of the fix.
func (c *Check) SetFix(code string, args ...string) {
	r := reason.New(code, args...)
	c.Fix, c.FixReason = r.Text, r.Reason
}

// Set sets the state and its detail.
func (c *Check) Set(state, code string, args ...string) {
	c.SetErr(state, reason.New(code, args...))
}

// SetErr is Set with an error, which has a code when it is a reason.
func (c *Check) SetErr(state string, err error) {
	r := reason.From(err)
	c.State, c.Detail, c.DetailReasons = state, r.Text, contract.Reasons(r.Reason)
}

// Reasons are the fix and the detail of a failed rule, as its finding has
// them.
func (c Check) Reasons() []contract.Reason {
	if c.FixReason.Code == "" {
		return nil
	}
	return append([]contract.Reason{c.FixReason}, c.DetailReasons...)
}

// Check states.
const (
	Pass    = "pass"
	Fail    = "fail"
	Unknown = "unknown"
)

// Server posture rules.
const (
	RuleUpdates  = "S1" // unattended security updates
	RulePassword = "S2" // sshd without passwords
	RuleRoot     = "S3" // sshd without root login
	RuleFirewall = "S4" // a host firewall
	RulePorts    = "S5" // no database or admin port on a public interface
	RuleReboot   = "S6" // no reboot pending
	RuleRelease  = "S7" // a supported release
)

// Now is the clock of S7; tests replace it.
var Now = time.Now

// ServerPosture evaluates the rules. installed are the binary packages.
func ServerPosture(sections map[string][]byte, d Distro, installed map[string]bool) []Check {
	family := d.Family()
	units := parseUnitStates(sections["unit-states"])
	out := []Check{
		updates(family, sections, units, installed),
	}
	out = append(out, sshd(sections["sshd-config"], installed)...)
	out = append(out,
		firewall(family, sections["firewall"], units),
		ports(sections),
		reboot(sections["reboot"]),
		release(d, sections["distro-info"]),
	)
	return out
}

// unitState is what systemctl says of a unit: is-enabled and is-active.
type unitState struct{ enabled, active string }

// parseUnitStates reads "unit enabled active" lines. nil without systemd.
func parseUnitStates(b []byte) map[string]unitState {
	if len(b) == 0 {
		return nil
	}
	out := map[string]unitState{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || !strings.Contains(f[0], ".") {
			continue
		}
		var s unitState
		if len(f) > 1 {
			s.enabled = f[1]
		}
		if len(f) > 2 {
			s.active = f[2]
		}
		out[f[0]] = s
	}
	return out
}

func enabled(units map[string]unitState, u string) bool {
	switch units[u].enabled {
	case "enabled", "enabled-runtime", "static", "alias":
		return true
	}
	return false
}

// S1: unattended-upgrades with its periodic setting on and apt's upgrade
// timer enabled; or dnf-automatic installing updates on a timer.
func updates(family string, sections map[string][]byte, units map[string]unitState, installed map[string]bool) Check {
	c := Check{Rule: RuleUpdates}
	switch family {
	case "dpkg":
		c.Path = "/etc/apt/apt.conf.d"
		c.SetFix("fix_s1_apt")
		if units == nil {
			c.Set(Unknown, "timers_unread")
			return c
		}
		value := ""
		for _, l := range strings.Split(string(sections["apt-periodic"]), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "APT::Periodic::Unattended-Upgrade "); ok {
				value = strings.Trim(strings.TrimSuffix(v, ";"), `"`)
			}
		}
		switch {
		case !installed["unattended-upgrades"]:
			c.Set(Fail, "s1_not_installed")
		case value == "" || value == "0":
			c.Set(Fail, "s1_off")
		case !enabled(units, "apt-daily-upgrade.timer"):
			c.Set(Fail, "s1_timer")
		default:
			c.State = Pass
		}
	case "rpm":
		c.Path = "/etc/dnf/automatic.conf"
		c.SetFix("fix_s1_dnf")
		if units == nil {
			c.Set(Unknown, "timers_unread")
			return c
		}
		apply := false
		for _, l := range strings.Split(string(sections["dnf-automatic"]), "\n") {
			k, v, ok := strings.Cut(l, "=")
			if ok && strings.TrimSpace(k) == "apply_updates" {
				switch strings.ToLower(strings.TrimSpace(v)) {
				case "yes", "true", "1", "on":
					apply = true
				}
			}
		}
		if enabled(units, "dnf-automatic-install.timer") || enabled(units, "dnf-automatic.timer") && apply {
			c.State = Pass
		} else {
			c.Set(Fail, "s1_dnf")
		}
	default:
		c.Set(Unknown, "s1_unsupported")
	}
	return c
}

// sshd gives S2 and S3 from sshd_config and the files it includes.
func sshd(b []byte, installed map[string]bool) []Check {
	const path = "/etc/ssh/sshd_config"
	pw := Check{Rule: RulePassword, Path: path}
	pw.SetFix("fix_s2", path)
	root := Check{Rule: RuleRoot, Path: path}
	root.SetFix("fix_s3", path)
	unknown := func(why error) []Check {
		pw.SetErr(Unknown, why)
		root.SetErr(Unknown, why)
		return []Check{pw, root}
	}
	if !installed[SSHServer] {
		return unknown(reason.New("sshd_not_installed"))
	}
	cfg, err := parseSSHD(b)
	if err != nil {
		return unknown(err)
	}
	// Passwords: PasswordAuthentication, and keyboard-interactive when PAM
	// asks for the password.
	pwa, pwErr := cfg.value("passwordauthentication", "yes")
	kbd, kbdErr := cfg.value("kbdinteractiveauthentication", "yes")
	pam, pamErr := cfg.value("usepam", "no")
	switch {
	case pwErr != nil:
		pw.SetErr(Unknown, pwErr)
	case pwa != "no":
		pw.Set(Fail, "setting_is", "PasswordAuthentication", pwa)
	case kbdErr != nil:
		pw.SetErr(Unknown, kbdErr)
	case kbd != "no" && pamErr != nil: // PAM decides whether it asks for passwords
		pw.SetErr(Unknown, pamErr)
	case kbd != "no" && pam == "yes":
		pw.Set(Fail, "s2_kbd", kbd)
	case cfg.matched("passwordauthentication", "yes"):
		pw.Set(Fail, "s2_match")
	default:
		pw.State = Pass
	}
	prl, err := cfg.value("permitrootlogin", "prohibit-password")
	switch {
	case err != nil:
		root.SetErr(Unknown, err)
	case prl != "no":
		root.Set(Fail, "setting_is", "PermitRootLogin", prl)
	case cfg.matchedNot("permitrootlogin", "no"):
		root.Set(Fail, "s3_match")
	default:
		root.State = Pass
	}
	return []Check{pw, root}
}

// sshdEntry is one setting, or a file that could not be read.
type sshdEntry struct {
	key, value string
	match      bool // inside a Match block
	unreadable string
}

type sshdConfig []sshdEntry

// value is the setting sshd uses outside Match blocks: the first one, as
// sshd takes the first value it reads. A file it could not read before
// that makes it unknown.
func (c sshdConfig) value(key, def string) (string, error) {
	for _, e := range c {
		switch {
		case e.unreadable != "":
			return "", reason.New("needs_root", e.unreadable)
		case !e.match && e.key == key:
			return e.value, nil
		}
	}
	return def, nil
}

func (c sshdConfig) matched(key, value string) bool {
	return slices.ContainsFunc(c, func(e sshdEntry) bool { return e.match && e.key == key && e.value == value })
}

func (c sshdConfig) matchedNot(key, value string) bool {
	return slices.ContainsFunc(c, func(e sshdEntry) bool { return e.match && e.key == key && e.value != value })
}

// parseSSHD reads the sshd-config item: "F file" then its lines ("L …")
// or "U" when it cannot be read, and for each Include pattern of the main
// file "I pattern" followed by the files it matched. The included files
// are spliced in where the Include is, in that order.
func parseSSHD(b []byte) (sshdConfig, error) {
	type file struct {
		path       string
		lines      []string
		unreadable bool
	}
	var main *file
	groups := map[string][]*file{}
	var cur *file
	var group string
	inGroups := false
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, "F "):
			cur = &file{path: l[2:]}
			if !inGroups && main == nil {
				main = cur
			} else {
				groups[group] = append(groups[group], cur)
			}
		case strings.HasPrefix(l, "I "):
			inGroups, group = true, l[2:]
			if _, ok := groups[group]; !ok {
				groups[group] = nil
			}
		case l == "U" && cur != nil:
			cur.unreadable = true
		case strings.HasPrefix(l, "L ") && cur != nil:
			cur.lines = append(cur.lines, l[2:])
		case l == "L" && cur != nil:
			cur.lines = append(cur.lines, "")
		}
	}
	if main == nil {
		return nil, reason.New("sshd_missing")
	}
	if main.unreadable {
		return nil, reason.New("needs_root", main.path)
	}
	var out sshdConfig
	var add func(f *file, nested bool) error
	add = func(f *file, nested bool) error {
		if f.unreadable {
			out = append(out, sshdEntry{unreadable: f.path})
			return nil
		}
		match := false
		for _, l := range f.lines {
			key, value := sshdLine(l)
			switch key {
			case "":
				continue
			case "match":
				match = true
				continue
			case "include":
				if nested {
					return reason.New("sshd_nested", f.path)
				}
				for _, p := range strings.Fields(value) {
					fs, ok := groups[p]
					if !ok {
						return reason.New("sshd_include", p)
					}
					for _, g := range fs {
						if err := add(g, true); err != nil {
							return err
						}
					}
				}
				continue
			}
			out = append(out, sshdEntry{key: key, value: strings.ToLower(value), match: match})
		}
		return nil
	}
	if err := add(main, false); err != nil {
		return nil, err
	}
	return out, nil
}

// sshdLine splits "Keyword value" or "Keyword=value", lowercasing the
// keyword; ChallengeResponseAuthentication is the old name of
// KbdInteractiveAuthentication.
func sshdLine(l string) (string, string) {
	l = strings.TrimSpace(l)
	if l == "" || strings.HasPrefix(l, "#") {
		return "", ""
	}
	i := strings.IndexAny(l, " \t=")
	if i < 0 {
		return strings.ToLower(l), ""
	}
	key := strings.ToLower(l[:i])
	value := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(l[i:]), "="))
	if key == "challengeresponseauthentication" {
		key = "kbdinteractiveauthentication"
	}
	if key != "include" {
		value, _, _ = strings.Cut(value, " ")
		value = strings.Trim(value, `"`)
	}
	return key, value
}

// S4: ufw enabled, or firewalld, nftables or netfilter-persistent active;
// on OpenRC, a firewall service in a runlevel. A provider's firewall is
// not visible from the server.
func firewall(family string, b []byte, units map[string]unitState) Check {
	c := Check{Rule: RuleFirewall}
	switch family {
	case "rpm":
		c.SetFix("fix_s4_firewalld")
	case "apk":
		c.SetFix("fix_s4_nftables")
	default:
		c.SetFix("fix_s4_ufw")
	}
	var ufwOn bool
	var rc []string
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "ufw "); ok {
			k, val, _ := strings.Cut(strings.TrimSpace(v), "=")
			if strings.TrimSpace(k) == "ENABLED" && strings.EqualFold(strings.Trim(strings.TrimSpace(val), `"`), "yes") {
				ufwOn = true
			}
		}
		if v, ok := strings.CutPrefix(l, "rc "); ok {
			rc = append(rc, v)
		}
	}
	switch {
	case ufwOn && units["ufw.service"].active == "active":
		c.State, c.Path = Pass, "/etc/ufw/ufw.conf"
	case units["firewalld.service"].active == "active", units["nftables.service"].active == "active",
		units["netfilter-persistent.service"].active == "active":
		c.State = Pass
	case slices.ContainsFunc(rc, func(s string) bool {
		return slices.Contains([]string{"iptables", "ip6tables", "nftables", "awall"}, s)
	}):
		c.State = Pass
	case units == nil && len(rc) == 0:
		c.Set(Unknown, "s4_unread")
	default:
		c.Set(Fail, "s4_none")
	}
	return c
}

// databasePorts are services that should not listen on a public
// interface: a fixed list, by port.
var databasePorts = map[int]string{
	2375: "the Docker API", 2376: "the Docker API", 2379: "etcd", 3306: "MySQL or MariaDB",
	5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis", 8086: "InfluxDB", 9042: "Cassandra",
	9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

// S5: none of those ports on a non-local interface.
func ports(sections map[string][]byte) Check {
	c := Check{Rule: RulePorts, Path: "/proc/net"}
	ls, ok := parseListeners(sections["net"])
	if !ok {
		c.Set(Unknown, "s5_unread")
		return c
	}
	var open []int
	for _, l := range ls {
		if _, db := databasePorts[l.port]; db && !l.ip.IsLoopback() {
			open = append(open, l.port)
		}
	}
	slices.Sort(open)
	open = slices.Compact(open)
	if len(open) == 0 {
		c.State = Pass
		return c
	}
	var what []string
	for _, p := range open {
		what = append(what, fmt.Sprintf("%s on port %d", databasePorts[p], p))
	}
	c.State, c.Detail = Fail, strings.Join(what, ", ")+" listens on every interface"
	for _, p := range open {
		name := strings.TrimPrefix(databasePorts[p], "the ")
		c.DetailReasons = append(c.DetailReasons, reason.New("s5_open", name, strconv.Itoa(p)).Reason)
	}
	c.SetFix("fix_s5")
	return c
}

// S6: /var/run/reboot-required on Debian and Ubuntu, needs-restarting -r
// on Red Hat's family.
func reboot(b []byte) Check {
	c := Check{Rule: RuleReboot}
	c.SetFix("fix_s6")
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	switch first := lines[0]; {
	case first == "required":
		c.Path = "/var/run/reboot-required"
		var pkgs []string
		for _, p := range lines[1:] {
			if p = strings.TrimSpace(p); validPackageName(p) {
				pkgs = append(pkgs, p)
			}
		}
		slices.Sort(pkgs)
		pkgs = slices.Compact(pkgs)
		c.Set(Fail, "s6_pending")
		if len(pkgs) > 0 && len(pkgs) <= 20 {
			c.Set(Fail, "s6_pending_for", strings.Join(pkgs, ", "))
		}
	case first == "none":
		c.State, c.Path = Pass, "/var/run/reboot-required"
	case first == "needs-restarting 0":
		c.State = Pass
	case first == "needs-restarting 1":
		c.Set(Fail, "s6_needs_restarting")
	default:
		c.Set(Unknown, "s6_unsupported")
	}
	return c
}

// S7: the release's end of support from the server's own distro-info
// tables: Ubuntu's standard support (eol-server, or eol) and Debian's
// long-term support (eol-lts, or eol). Raspbian follows Debian.
func release(d Distro, b []byte) Check {
	c := Check{Rule: RuleRelease}
	c.SetFix("fix_s7", d.Pretty)
	var table string
	switch d.ID {
	case "ubuntu":
		table = "/usr/share/distro-info/ubuntu.csv"
	case "debian", "raspbian":
		table = "/usr/share/distro-info/debian.csv"
	default:
		c.Set(Unknown, "s7_unsupported")
		return c
	}
	c.Path = table
	var eol string
	for _, l := range strings.Split(string(b), "\n") {
		rest, ok := strings.CutPrefix(l, table+":")
		if !ok {
			continue
		}
		f := strings.Split(rest, ",")
		if len(f) < 6 || d.Codename == "" || f[2] != d.Codename {
			continue
		}
		eol = f[5]
		if len(f) > 6 && f[6] != "" {
			eol = f[6]
		}
	}
	end, err := time.Parse("2006-01-02", eol)
	if err != nil {
		c.Set(Unknown, "s7_unknown")
		return c
	}
	if Now().After(end.Add(24 * time.Hour)) {
		c.Set(Fail, "s7_ended", eol)
		return c
	}
	c.State, c.Detail = Pass, "supported until "+eol
	return c
}
