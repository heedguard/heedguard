package inventory

import (
	"strings"
	"testing"
	"time"
)

var (
	ubuntu  = Distro{ID: "ubuntu", VersionID: "26.04", Codename: "resolute", Pretty: "Ubuntu 26.04 LTS"}
	debian  = Distro{ID: "debian", VersionID: "12", Codename: "bookworm", Pretty: "Debian 12"}
	rocky   = Distro{ID: "rocky", VersionID: "9.4", Pretty: "Rocky Linux 9.4"}
	alpine  = Distro{ID: "alpine", VersionID: "3.20.3", Pretty: "Alpine Linux v3.20"}
	withSSH = installedSet(SSHServer, "unattended-upgrades")
)

// A good Ubuntu server, as ragnar3 was read on 2026-12-12, with
// its unreadable cloud-init file after the hardening one.
func goodUbuntu() map[string][]byte {
	return map[string][]byte{
		"apt-periodic": []byte(`APT::Periodic::Unattended-Upgrade "1";` + "\n"),
		"unit-states": []byte("apt-daily-upgrade.timer enabled inactive\nunattended-upgrades.service enabled active\ndnf-automatic.timer  \n" +
			"ufw.service enabled active\nfirewalld.service  inactive\n"),
		"sshd-config": []byte(`F /etc/ssh/sshd_config
L # comment
L Include /etc/ssh/sshd_config.d/*.conf
L PermitRootLogin yes
L KbdInteractiveAuthentication no
L UsePAM yes
I /etc/ssh/sshd_config.d/*.conf
F /etc/ssh/sshd_config.d/10-harden.conf
L PermitRootLogin no
L PasswordAuthentication no
L KbdInteractiveAuthentication no
F /etc/ssh/sshd_config.d/50-cloud-init.conf
U
`),
		"firewall":    []byte("ufw # comment\nufw ENABLED=yes\nufw LOGLEVEL=low\n"),
		"net":         []byte(ubuntuNet),
		"reboot":      []byte("none\n"),
		"distro-info": []byte("/usr/share/distro-info/ubuntu.csv:version,codename,series,created,release,eol,eol-server,eol-esm\n/usr/share/distro-info/ubuntu.csv:26.04 LTS,Resolute Raccoon,resolute,2025-10-16,2026-04-23,2031-05-29,2031-05-29,2036-04-23\n/usr/share/distro-info/ubuntu.csv:20.04 LTS,Focal Fossa,focal,2019-10-17,2020-04-23,2025-05-29,2025-05-29,2030-04-23\n"),
	}
}

func rule(t *testing.T, cs []Check, id string) Check {
	t.Helper()
	for _, c := range cs {
		if c.Rule == id {
			return c
		}
	}
	t.Fatalf("no %s in %+v", id, cs)
	return Check{}
}

func TestServerPosture(t *testing.T) {
	old := Now
	t.Cleanup(func() { Now = old })
	Now = func() time.Time { return time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC) }

	type tc struct {
		name   string
		d      Distro
		inst   map[string]bool
		change func(map[string][]byte)
		rule   string
		state  string
		detail string // a part of it
	}
	set := func(k, v string) func(map[string][]byte) { return func(s map[string][]byte) { s[k] = []byte(v) } }
	drop := func(k string) func(map[string][]byte) { return func(s map[string][]byte) { delete(s, k) } }
	none := func(map[string][]byte) {}
	sshd := func(lines ...string) func(map[string][]byte) {
		return set("sshd-config", "F /etc/ssh/sshd_config\n"+strings.Join(lines, "\n")+"\n")
	}
	cases := []tc{
		// S1. Unattended updates.
		{"apt on", ubuntu, withSSH, none, RuleUpdates, Pass, ""},
		{"apt not installed", ubuntu, installedSet(SSHServer), none, RuleUpdates, Fail, "not installed"},
		{"apt off", ubuntu, withSSH, set("apt-periodic", `APT::Periodic::Unattended-Upgrade "0";`), RuleUpdates, Fail, "is off"},
		{"apt unset", ubuntu, withSSH, drop("apt-periodic"), RuleUpdates, Fail, "is off"},
		{"apt timer off", ubuntu, withSSH, set("unit-states", "apt-daily-upgrade.timer disabled inactive\n"), RuleUpdates, Fail, "timer"},
		{"apt no systemd", ubuntu, withSSH, drop("unit-states"), RuleUpdates, Unknown, "systemd"},
		{"dnf install timer", rocky, withSSH, set("unit-states", "dnf-automatic-install.timer enabled active\n"), RuleUpdates, Pass, ""},
		{"dnf timer applies", rocky, withSSH, func(s map[string][]byte) {
			s["unit-states"], s["dnf-automatic"] = []byte("dnf-automatic.timer enabled active\n"), []byte("[commands]\napply_updates = yes\n")
		}, RuleUpdates, Pass, ""},
		{"dnf timer downloads only", rocky, withSSH, func(s map[string][]byte) {
			s["unit-states"], s["dnf-automatic"] = []byte("dnf-automatic.timer enabled active\n"), []byte("[commands]\napply_updates = no\n")
		}, RuleUpdates, Fail, "dnf-automatic"},
		{"alpine updates", alpine, withSSH, none, RuleUpdates, Unknown, "no standard way"},

		// S2 and S3. sshd: the first value wins; an unreadable file before
		// it makes it unknown.
		{"password off", ubuntu, withSSH, none, RulePassword, Pass, ""},
		{"root off", ubuntu, withSSH, none, RuleRoot, Pass, ""},
		{"password default", debian, withSSH, sshd("L PermitRootLogin no"), RulePassword, Fail, "PasswordAuthentication is yes"},
		{"root default", debian, withSSH, sshd("L PasswordAuthentication no"), RuleRoot, Fail, "prohibit-password"},
		{"root yes", debian, withSSH, sshd("L PermitRootLogin=yes"), RuleRoot, Fail, "is yes"},
		{"password unreadable first", debian, withSSH, sshd("L Include /etc/ssh/sshd_config.d/*.conf", "L PasswordAuthentication no",
			"I /etc/ssh/sshd_config.d/*.conf", "F /etc/ssh/sshd_config.d/50-cloud-init.conf", "U"), RulePassword, Unknown, "without root"},
		{"folder unreadable", debian, withSSH, sshd("L Include /etc/ssh/sshd_config.d/*.conf", "L PermitRootLogin no",
			"I /etc/ssh/sshd_config.d/*.conf", "F /etc/ssh/sshd_config.d/*.conf", "U"), RuleRoot, Unknown, "without root"},
		{"main unreadable", debian, withSSH, set("sshd-config", "F /etc/ssh/sshd_config\nU\n"), RuleRoot, Unknown, "without root"},
		{"no sshd_config", debian, withSSH, drop("sshd-config"), RulePassword, Unknown, "not found"},
		{"no sshd", debian, installedSet("unattended-upgrades"), none, RulePassword, Unknown, "not installed"},
		{"keyboard after unreadable", debian, withSSH, sshd("L PasswordAuthentication no", "L Include x.conf", "L KbdInteractiveAuthentication no",
			"I x.conf", "F /etc/ssh/x.conf", "U"), RulePassword, Unknown, "without root"},
		{"keyboard with PAM", debian, withSSH, sshd("L PasswordAuthentication no", "L UsePAM yes"), RulePassword, Fail, "KbdInteractiveAuthentication is yes"},
		{"keyboard without PAM", debian, withSSH, sshd("L PasswordAuthentication no"), RulePassword, Pass, ""},
		{"old keyboard name", debian, withSSH, sshd("L PasswordAuthentication no", "L ChallengeResponseAuthentication no", "L UsePAM yes"), RulePassword, Pass, ""},
		{"match allows passwords", debian, withSSH, sshd("L PasswordAuthentication no", "L Match User deploy", "L   PasswordAuthentication yes"), RulePassword, Fail, "Match"},
		{"match allows root", debian, withSSH, sshd("L PermitRootLogin no", "L Match Address 10.0.0.0/8", "L PermitRootLogin prohibit-password"), RuleRoot, Fail, "Match"},
		{"nested include", debian, withSSH, sshd("L Include a.conf", "I a.conf", "F /etc/ssh/a.conf", "L Include b.conf"), RuleRoot, Unknown, "further files"},

		// S4. Firewall.
		{"ufw", ubuntu, withSSH, none, RuleFirewall, Pass, ""},
		{"ufw disabled", ubuntu, withSSH, set("firewall", "ufw ENABLED=no\n"), RuleFirewall, Fail, "no firewall"},
		{"firewalld", rocky, withSSH, set("unit-states", "firewalld.service enabled active\n"), RuleFirewall, Pass, ""},
		{"openrc nftables", alpine, withSSH, func(s map[string][]byte) { s["firewall"] = []byte("rc sshd\nrc nftables\n"); delete(s, "unit-states") }, RuleFirewall, Pass, ""},
		{"nothing readable", alpine, withSSH, func(s map[string][]byte) { delete(s, "firewall"); delete(s, "unit-states") }, RuleFirewall, Unknown, "OpenRC"},

		// S5. Database ports.
		{"redis on loopback", ubuntu, withSSH, none, RulePorts, Pass, ""},
		{"redis open", ubuntu, withSSH, set("net", strings.Replace(ubuntuNet, "0100007F:18EB", "00000000:18EB", 1)), RulePorts, Fail, "Redis on port 6379"},
		{"ports unread", ubuntu, withSSH, drop("net"), RulePorts, Unknown, "sockets"},

		// S6. Reboot.
		{"no reboot", ubuntu, withSSH, none, RuleReboot, Pass, ""},
		{"reboot pending", ubuntu, withSSH, set("reboot", "required\nlibc6\nlinux-image-7.0.0-48-generic\n$(rm -rf /)\n"), RuleReboot, Fail, "for libc6, linux-image-7.0.0-48-generic"},
		{"needs-restarting", rocky, withSSH, set("reboot", "needs-restarting 1\n"), RuleReboot, Fail, "needs-restarting"},
		{"no reboot info", alpine, withSSH, drop("reboot"), RuleReboot, Unknown, "does not say"},

		// S7. Supported release.
		{"supported", ubuntu, withSSH, none, RuleRelease, Pass, "2031-05-29"},
		{"ended", Distro{ID: "ubuntu", Codename: "focal", Pretty: "Ubuntu 20.04"}, withSSH, none, RuleRelease, Fail, "ended on 2025-05-29"},
		{"debian lts", debian, withSSH, set("distro-info", "/usr/share/distro-info/debian.csv:12,Bookworm,bookworm,2021-08-14,2023-06-10,2026-07-11,2028-06-30,2033-06-30\n"), RuleRelease, Pass, "2028-06-30"},
		{"not in tables", debian, withSSH, none, RuleRelease, Unknown, "not in"},
		{"rocky release", rocky, withSSH, none, RuleRelease, Unknown, "no support calendar"},
	}
	for _, c := range cases {
		s := goodUbuntu()
		c.change(s)
		got := rule(t, ServerPosture(s, c.d, c.inst), c.rule)
		if got.State != c.state || !strings.Contains(got.Detail, c.detail) {
			t.Errorf("%s: %s %s %q, want %s with %q", c.name, got.Rule, got.State, got.Detail, c.state, c.detail)
		}
		if got.State == Fail && got.Fix == "" {
			t.Errorf("%s: no fix", c.name)
		}
	}
}
