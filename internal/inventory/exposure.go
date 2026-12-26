package inventory

// Exposure on a server: which installed packages a
// process listening on a non-local interface belongs to. Without root the
// process behind a socket of another user cannot be read, so a listener is
// attributed only through what the server states without guessing:
//
//  1. a systemd socket unit listening on that address, through the service
//     it activates;
//  2. otherwise, when the socket's owner is not root and every process of
//     that user runs in one systemd service, through that service;
//
// and then from the service's ExecStart to the package that owns it. A
// listener on the SSH port is sshd's, and the openssh-server package is
// always exposed. Anything else is not attributed: its port is listed
// apart and makes no package exposed.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

// Exposure is what a server's listeners say about its packages.
type Exposure struct {
	// Packages are the binary packages exposed, sorted.
	Packages []string `json:"packages"`
	// Unattributed are the non-local listeners no package could be tied
	// to, as "tcp 80" or "udp 5353", sorted and without repeats.
	Unattributed []string `json:"unattributed,omitempty"`
}

// SSHServer is the package of sshd on every distribution HeedGuard reads.
const SSHServer = "openssh-server"

// listener is one socket from /proc/net.
type listener struct {
	proto string // tcp, udp
	ip    net.IP
	port  int
	uid   int
}

// ParseExposure reads the sections of the exposure items. installed are
// the binary package names of the server; only those can be exposed. With
// no listeners section it returns nil: the exposure is unknown.
func ParseExposure(sections map[string][]byte, installed map[string]bool) *Exposure {
	ls, ok := parseListeners(sections["net"])
	if !ok {
		return nil
	}
	sshPort := parseSSHPort(sections["ssh-connection"])
	units := parseUnits(sections["units"])
	owners := parseOwners(sections["unit-owners"])
	sockets := parseSocketUnits(sections["socket-units"])
	uidUnits := processUnits(sections["proc-uids"], sections["proc-units"])

	exposed := map[string]bool{}
	if installed[SSHServer] {
		exposed[SSHServer] = true
	}
	var apart []string
	for _, l := range ls {
		if l.ip.IsLoopback() || (sshPort > 0 && l.proto == "tcp" && l.port == sshPort) {
			continue
		}
		svc := sockets[l.proto+" "+net.JoinHostPort(l.ip.String(), strconv.Itoa(l.port))]
		if svc == "" && l.uid != 0 {
			svc = uidUnits[l.uid]
		}
		var pkgs []string
		if path := units[svc]; svc != "" && path != "" {
			for _, p := range owners[path] {
				if installed[p] {
					pkgs = append(pkgs, p)
				}
			}
		}
		if len(pkgs) == 0 {
			apart = append(apart, fmt.Sprintf("%s %d", l.proto, l.port))
			continue
		}
		for _, p := range pkgs {
			exposed[p] = true
		}
	}
	e := &Exposure{Packages: []string{}}
	for p := range exposed {
		e.Packages = append(e.Packages, p)
	}
	slices.Sort(e.Packages)
	slices.SortFunc(apart, func(a, b string) int {
		pa, _ := strconv.Atoi(a[4:])
		pb, _ := strconv.Atoi(b[4:])
		if pa != pb {
			return pa - pb
		}
		return strings.Compare(a, b)
	})
	e.Unattributed = slices.Compact(apart)
	return e
}

// parseListeners reads `grep -H . /proc/net/{tcp,tcp6,udp,udp6}`: TCP
// sockets in LISTEN and unconnected UDP ones. ok is false when no table
// could be read.
func parseListeners(b []byte) ([]listener, bool) {
	var out []listener
	ok := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		file, line, found := strings.Cut(sc.Text(), ":")
		if !found {
			continue
		}
		var proto string
		switch file {
		case "/proc/net/tcp", "/proc/net/tcp6":
			proto = "tcp"
		case "/proc/net/udp", "/proc/net/udp6":
			proto = "udp"
		default:
			continue
		}
		ok = true
		f := strings.Fields(line)
		// sl local_address rem_address st tx:rx tr:when retrnsmt uid …
		if len(f) < 8 || f[0] == "sl" {
			continue
		}
		state := f[3]
		if proto == "tcp" && state != "0A" || proto == "udp" && state != "07" {
			continue
		}
		if proto == "udp" {
			if _, rport, err := hexAddr(f[2]); err != nil || rport != 0 {
				continue // connected: a client, not a listener
			}
		}
		ip, port, err := hexAddr(f[1])
		if err != nil || port == 0 {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		if err != nil || uid < 0 {
			continue
		}
		out = append(out, listener{proto, ip, port, uid})
	}
	return out, ok
}

// hexAddr reads /proc/net's ADDR:PORT: the address in 32-bit words of host
// (little-endian) order, the port big-endian.
func hexAddr(s string) (net.IP, int, error) {
	a, p, ok := strings.Cut(s, ":")
	if !ok || len(p) != 4 || (len(a) != 8 && len(a) != 32) {
		return nil, 0, fmt.Errorf("bad address %q", s)
	}
	raw, err := hex.DecodeString(a)
	if err != nil {
		return nil, 0, err
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return nil, 0, err
	}
	ip := net.IP(raw)
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip, int(port), nil
}

// parseSSHPort reads $SSH_CONNECTION: client address and port, server
// address and port. The server port is where this connection reached sshd.
func parseSSHPort(b []byte) int {
	f := strings.Fields(string(b))
	if len(f) != 4 {
		return 0
	}
	p, err := strconv.Atoi(f[3])
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}

// parseUnits reads `systemctl show -p Id,ExecStart` of the running
// services: each unit's executable. Records are separated by blank lines
// and their properties come in any order.
func parseUnits(b []byte) map[string]string {
	out := map[string]string{}
	for _, rec := range strings.Split(string(b), "\n\n") {
		var id, path string
		for _, l := range strings.Split(rec, "\n") {
			switch {
			case strings.HasPrefix(l, "Id="):
				id = l[3:]
			case strings.HasPrefix(l, "ExecStart={ path=") && path == "":
				p, _, _ := strings.Cut(l[len("ExecStart={ path="):], " ;")
				path = p
			}
		}
		if validUnit(id) && strings.HasPrefix(path, "/") {
			out[id] = path
		}
	}
	return out
}

func validUnit(id string) bool {
	if !strings.HasSuffix(id, ".service") || len(id) > 256 {
		return false
	}
	return !strings.ContainsAny(id, " \t/")
}

// parseOwners reads the unit-owners item: "P path" for each executable,
// then dpkg-query's "D pkg[:arch][, pkg]: path", or rpm's "F path" and
// "R name". A path without /usr is the same executable.
func parseOwners(b []byte) map[string][]string {
	lines := strings.Split(string(b), "\n")
	asked := map[string]bool{}
	for _, l := range lines {
		if p, ok := strings.CutPrefix(l, "P "); ok {
			asked[p] = true
		}
	}
	exe := func(path string) string {
		switch {
		case asked[path]:
			return path
		case asked["/usr"+path]:
			return "/usr" + path
		}
		return ""
	}
	out := map[string][]string{}
	var cur string
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "D "):
			i := strings.LastIndex(l, ": ")
			if i < 0 || strings.HasPrefix(l, "D diversion ") {
				continue
			}
			path := exe(l[i+2:])
			if path == "" {
				continue
			}
			for _, p := range strings.Split(l[2:i], ", ") {
				p, _, _ = strings.Cut(p, ":") // name:arch
				if validPackageName(p) {
					out[path] = append(out[path], p)
				}
			}
		case strings.HasPrefix(l, "F "):
			cur = exe(l[2:])
		case strings.HasPrefix(l, "R ") && cur != "":
			if p := l[2:]; validPackageName(p) {
				out[cur] = append(out[cur], p)
			}
		}
	}
	for k, v := range out {
		slices.Sort(v)
		out[k] = slices.Compact(v)
	}
	return out
}

func validPackageName(p string) bool {
	if p == "" || len(p) > 256 {
		return false
	}
	for _, c := range p {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("+-._~", c)) {
			return false
		}
	}
	return true
}

// parseSocketUnits reads `systemctl list-sockets --full`: listen address,
// socket unit, service it activates. Only IP listeners are kept, keyed as
// "tcp host:port"; systemd's list does not say the protocol, so both get
// the service.
func parseSocketUnits(b []byte) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) != 3 || !validUnit(f[2]) {
			continue
		}
		host, port, err := net.SplitHostPort(f[0])
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		addr := net.JoinHostPort(ip.String(), port)
		out["tcp "+addr], out["udp "+addr] = f[2], f[2]
	}
	return out
}

// processUnits maps a user to the one systemd service all its processes
// run in. A user with a process outside a service, or in several, maps to
// nothing.
func processUnits(uids, cgroups []byte) map[int]string {
	pidUID := map[string]int{}
	for _, l := range strings.Split(string(uids), "\n") {
		// /proc/123/status:Uid:	1000	1000	1000	1000
		pid, rest, ok := procLine(l, "/status:")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 3 || f[0] != "Uid:" {
			continue
		}
		if u, err := strconv.Atoi(f[2]); err == nil && u >= 0 { // effective
			pidUID[pid] = u
		}
	}
	pidUnit := map[string]string{}
	for _, l := range strings.Split(string(cgroups), "\n") {
		// /proc/123/cgroup:0::/system.slice/redis-server.service
		pid, rest, ok := procLine(l, "/cgroup:")
		if !ok {
			continue
		}
		i := strings.LastIndexByte(rest, ':')
		unit := ""
		for _, part := range strings.Split(rest[i+1:], "/") {
			if validUnit(part) {
				unit = part
			}
		}
		pidUnit[pid] = unit
	}
	units := map[int]string{}
	mixed := map[int]bool{}
	for pid, u := range pidUID {
		unit, seen := pidUnit[pid]
		switch {
		case !seen || unit == "":
			mixed[u] = true
		case units[u] == "":
			units[u] = unit
		case units[u] != unit:
			mixed[u] = true
		}
	}
	for u := range mixed {
		delete(units, u)
	}
	delete(units, 0)
	return units
}

func procLine(l, suffix string) (pid, rest string, ok bool) {
	if !strings.HasPrefix(l, "/proc/") {
		return "", "", false
	}
	pid, rest, ok = strings.Cut(l[len("/proc/"):], suffix)
	if !ok || pid == "" || strings.Trim(pid, "0123456789") != "" {
		return "", "", false
	}
	return pid, rest, true
}
