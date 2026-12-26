package inventory

import (
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The tables below follow what two real servers gave on 2026-12-12,
// with documentation addresses: an Ubuntu 26.04 with nginx (root) on 80
// and 443, redis on loopback and sshd through ssh.socket, and a Raspbian 13
// with avahi (its own user) on UDP and sshd as a plain service.

const ubuntuNet = `/proc/net/tcp:  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
/proc/net/tcp:   0: 3600007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   989        0 1 1 0 100 0 0 10 5 -1
/proc/net/tcp:   1: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2 1 0 100 0 0 10 5 -1
/proc/net/tcp:   2: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0 100 0 0 10 5 -1
/proc/net/tcp:   3: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 1 0 100 0 0 10 5 -1
/proc/net/tcp:   4: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1 0 100 0 0 10 5 -1
/proc/net/tcp:   5: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   103        0 6 1 0 100 0 0 10 5 -1
/proc/net/tcp:   6: 0700A8C0:0016 0200A8C0:D2F1 01 00000000:00000000 02:000A1B2C 00000000     0        0 7 4 0 20 4 30 10 -1
/proc/net/tcp6:  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
/proc/net/tcp6:   0: 00000000000000000000000001000000:18EB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000   103        0 8 1 0 100 0 0 10 0
/proc/net/tcp6:   1: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 9 1 0 100 0 0 10 0
/proc/net/udp:  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
/proc/net/udp:  1: 0100007F:0143 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 10 2 0 0
/proc/net/udp:  2: 3600007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   989        0 11 2 0 0
`

const ubuntuUnits = `Id=nginx.service
ExecStart={ path=/usr/sbin/nginx ; argv[]=/usr/sbin/nginx -g daemon on; master_process on; ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }

ExecStart={ path=/usr/bin/redis-server ; argv[]=/usr/bin/redis-server /etc/redis/redis.conf ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
Id=redis-server.service

Id=ssh.service
ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }

Id=systemd-resolved.service
ExecStart={ path=/usr/lib/systemd/systemd-resolved ; argv[]=/usr/lib/systemd/systemd-resolved ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }
`

const ubuntuOwners = `P /usr/bin/redis-server
P /usr/lib/systemd/systemd-resolved
P /usr/sbin/nginx
P /usr/sbin/sshd
D redis-server: /usr/bin/redis-server
D systemd-resolved: /usr/lib/systemd/systemd-resolved
D nginx: /usr/sbin/nginx
D openssh-server: /usr/sbin/sshd
`

const ubuntuSockets = `0.0.0.0:22                                      ssh.socket                           ssh.service
[::]:22                                         ssh.socket                           ssh.service
kobject-uevent 1                                systemd-udevd-kernel.socket          systemd-udevd.service
/run/dbus/system_bus_socket                     dbus.socket                          dbus.service
`

const ubuntuUIDs = `/proc/1/status:Uid:	0	0	0	0
/proc/38855/status:Uid:	103	103	103	103
/proc/38856/status:Uid:	989	989	989	989
/proc/38910/status:Uid:	0	0	0	0
/proc/47877/status:Uid:	33	33	33	33
/proc/39049/status:Uid:	1000	1000	1000	1000
`

const ubuntuCgroups = `/proc/1/cgroup:0::/init.scope
/proc/38855/cgroup:0::/system.slice/redis-server.service
/proc/38856/cgroup:0::/system.slice/systemd-resolved.service
/proc/38910/cgroup:0::/system.slice/nginx.service
/proc/47877/cgroup:0::/system.slice/nginx.service
/proc/39049/cgroup:0::/user.slice/user-1000.slice/session-3.scope
`

func ubuntuSections() map[string][]byte {
	return map[string][]byte{
		"net": []byte(ubuntuNet), "ssh-connection": []byte("198.51.100.4 15811 203.0.113.7 22\n"),
		"units": []byte(ubuntuUnits), "unit-owners": []byte(ubuntuOwners), "socket-units": []byte(ubuntuSockets),
		"proc-uids": []byte(ubuntuUIDs), "proc-units": []byte(ubuntuCgroups),
	}
}

func installedSet(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

func check(t *testing.T, name string, e *Exposure, pkgs, apart string) {
	t.Helper()
	if e == nil {
		t.Fatalf("%s: no exposure", name)
	}
	if got := strings.Join(e.Packages, " "); got != pkgs {
		t.Errorf("%s: exposed %q, want %q", name, got, pkgs)
	}
	if got := strings.Join(e.Unattributed, ", "); got != apart {
		t.Errorf("%s: apart %q, want %q", name, got, apart)
	}
}

func TestExposureUbuntu(t *testing.T) {
	all := installedSet("openssh-server", "nginx", "redis-server", "systemd-resolved")
	// nginx listens as root: not attributable without root. redis and
	// resolved are on loopback; an established connection is no listener.
	check(t, "ubuntu", ParseExposure(ubuntuSections(), all), "openssh-server", "tcp 80, tcp 443")

	// Redis on every interface, as its own user: attributed through its
	// unit.
	s := ubuntuSections()
	s["net"] = []byte(strings.Replace(ubuntuNet, "0100007F:18EB", "00000000:18EB", 1))
	check(t, "redis open", ParseExposure(s, all), "openssh-server redis-server", "tcp 80, tcp 443")

	// The same, but a process of redis's user runs outside its unit:
	// not attributed.
	s["proc-uids"] = []byte(ubuntuUIDs + "/proc/50000/status:Uid:	103	103	103	103\n")
	s["proc-units"] = []byte(ubuntuCgroups + "/proc/50000/cgroup:0::/user.slice/user-103.slice/session-9.scope\n")
	check(t, "redis mixed", ParseExposure(s, all), "openssh-server", "tcp 80, tcp 443, tcp 6379")

	// /proc mounted with hidepid: no other user's processes.
	s = ubuntuSections()
	s["net"] = []byte(strings.Replace(ubuntuNet, "0100007F:18EB", "00000000:18EB", 1))
	s["proc-uids"], s["proc-units"] = nil, nil
	check(t, "hidepid", ParseExposure(s, all), "openssh-server", "tcp 80, tcp 443, tcp 6379")

	// sshd on another port, as this connection says: port 22 is just a port.
	s = ubuntuSections()
	s["ssh-connection"] = []byte("198.51.100.4 15811 203.0.113.7 2222\n")
	s["socket-units"] = nil
	check(t, "ssh elsewhere", ParseExposure(s, all), "openssh-server", "tcp 22, tcp 80, tcp 443")

	// A package that is not installed is never exposed.
	check(t, "not installed", ParseExposure(ubuntuSections(), installedSet("nginx")), "", "tcp 80, tcp 443")

	// Without the listeners, the exposure is unknown.
	s = ubuntuSections()
	delete(s, "net")
	if e := ParseExposure(s, all); e != nil {
		t.Errorf("no listeners: %+v", e)
	}
	// Tables that list nothing are known: nothing listens.
	s["net"] = []byte("/proc/net/tcp:  sl  local_address rem_address   st\n")
	check(t, "empty", ParseExposure(s, all), "openssh-server", "")
}

func TestExposureRaspbian(t *testing.T) {
	s := map[string][]byte{
		"net": []byte(`/proc/net/tcp:   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
/proc/net/tcp:   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2 1 0 100 0 0 10 0
/proc/net/tcp6:   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3 1 0 100 0 0 10 0
/proc/net/udp:  1: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 4 2 0 0
/proc/net/udp:  2: 00000000:97E5 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 5 2 0 0
/proc/net/udp:  3: 0700A8C0:B3A2 0100A8C0:0035 01 00000000:00000000 00:00000000 00000000     0        0 6 2 0 0
/proc/net/udp6:  0: 00000000000000000000000000000000:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 7 2 0 0
`),
		"ssh-connection": []byte("192.168.0.2 53112 192.168.0.7 22\n"),
		"units": []byte(`ExecStart={ path=/usr/sbin/avahi-daemon ; argv[]=/usr/sbin/avahi-daemon -s ; ignore_errors=no ; pid=0 ; code=(null) ; status=0/0 }
Id=avahi-daemon.service

ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; pid=0 ; code=(null) ; status=0/0 }
Id=ssh.service
`),
		// Lists from before merged /usr: dpkg-query answers for the path
		// without it.
		"unit-owners": []byte("P /usr/sbin/avahi-daemon\nP /usr/sbin/sshd\nD avahi-daemon: /usr/sbin/avahi-daemon\nD openssh-server: /sbin/sshd\n"),
		"proc-uids":   []byte("/proc/600/status:Uid:\t101\t101\t101\t101\n/proc/601/status:Uid:\t101\t101\t101\t101\n"),
		"proc-units":  []byte("/proc/600/cgroup:0::/system.slice/avahi-daemon.service\n/proc/601/cgroup:0::/system.slice/avahi-daemon.service\n"),
	}
	check(t, "raspbian", ParseExposure(s, installedSet("openssh-server", "avahi-daemon")), "avahi-daemon openssh-server", "")
}

func TestExposureRPM(t *testing.T) {
	s := map[string][]byte{
		"net":            []byte("/proc/net/tcp:   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   990        0 1 1 0 100 0 0 10 0\n"),
		"ssh-connection": []byte("198.51.100.4 15811 203.0.113.9 22\n"),
		"units":          []byte("Id=grafana-server.service\nExecStart={ path=/usr/share/grafana/bin/grafana ; argv[]=/usr/share/grafana/bin/grafana server ; pid=0 }\n"),
		// cgroup v1, as on older systemd.
		"proc-uids":   []byte("/proc/700/status:Uid:\t990\t990\t990\t990\n"),
		"proc-units":  []byte("/proc/700/cgroup:1:name=systemd:/system.slice/grafana-server.service\n"),
		"unit-owners": []byte("P /usr/share/grafana/bin/grafana\nF /usr/share/grafana/bin/grafana\nR grafana\n"),
	}
	check(t, "rpm", ParseExposure(s, installedSet("grafana", "openssh-server")), "grafana openssh-server", "")
}

// What the server sends is untrusted: odd lines are skipped, never taken
// for a package.
func TestExposureHostile(t *testing.T) {
	s := ubuntuSections()
	s["net"] = []byte(ubuntuNet + strings.Join([]string{
		"/proc/net/tcp: 9: ZZ000000:0050 00000000:0000 0A 0 0 0 103 0 1",
		"/proc/net/tcp: 9: 00000000:0050 00000000:0000 0A 0 0 0 -1 0 1",
		"/proc/net/tcp: 9: 00000000:0000 00000000:0000 0A 0 0 0 103 0 1",
		"/etc/passwd:root:x:0:0",
		"/proc/net/tcp: short",
	}, "\n") + "\n")
	s["unit-owners"] = []byte(ubuntuOwners + "D evil; rm -rf /: /usr/sbin/nginx\nD diversion by x from: /usr/sbin/nginx\nD other: /usr/sbin/not-asked\nR loose\n")
	s["units"] = []byte(ubuntuUnits + "\nId=../../x.service\nExecStart={ path=/usr/sbin/nginx ; }\n\nId=relative.service\nExecStart={ path=nginx ; }\n")
	s["proc-uids"] = []byte(ubuntuUIDs + "/proc/abc/status:Uid:\t103\t103\t103\t103\n/proc//status:Uid:\t5\t5\n")
	all := installedSet("openssh-server", "nginx", "redis-server", "systemd-resolved", "loose", "other")
	e := ParseExposure(s, all)
	check(t, "hostile", e, "openssh-server", "tcp 80, tcp 443")
	if o := parseOwners(s["unit-owners"]); !slices.Equal(o["/usr/sbin/nginx"], []string{"nginx"}) || len(o["/usr/sbin/not-asked"]) > 0 {
		t.Errorf("owners: %v", o)
	}
}

func TestHexAddr(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:0016":                         "127.0.0.1:22",
		"0700A8C0:1F90":                         "192.168.0.7:8080",
		"00000000000000000000000001000000:18EB": "::1:6379",
		"0000000000000000FFFF00000100007F:0050": "127.0.0.1:80", // v4-mapped
		"B80D0120000000000000000001000000:01BB": "2001:db8::1:443",
	} {
		ip, port, err := hexAddr(in)
		if err != nil || ip.String()+":"+strconv.Itoa(port) != want {
			t.Errorf("%s: %v %d %v, want %s", in, ip, port, err, want)
		}
	}
	for _, bad := range []string{"", "0100007F", "0100007F:16", "01007F:0016", "GG00007F:0016"} {
		if _, _, err := hexAddr(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
