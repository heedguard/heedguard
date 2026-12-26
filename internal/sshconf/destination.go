package sshconf

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Destination is a server as the user names it: a Host alias of the SSH
// configuration or a host name, with a user and a port when they wrote them.
// Its text is untrusted: it becomes arguments of ssh and is shown.
type Destination struct {
	User string // "" leaves it to ssh
	Host string // an alias, a host name or an IP address, without brackets
	Port string // "" leaves it to ssh
}

var (
	userRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	portRE = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
)

// ErrDestination does not repeat what was written: it may hold anything.
var ErrDestination = errors.New("write a server as an alias of ~/.ssh/config, user@server or user@server:port (letters, digits, dots, dashes and underscores; an IPv6 address goes in brackets)")

// ParseDestination reads `[user@]host[:port]`. Nothing in it can start with
// a dash, so no part passes for an option of ssh.
func ParseDestination(s string) (Destination, error) {
	var d Destination
	rest := s
	if u, after, ok := strings.Cut(s, "@"); ok {
		if !userRE.MatchString(u) {
			return Destination{}, ErrDestination
		}
		d.User, rest = u, after
	}
	port, hasPort := "", false
	if inner, ok := strings.CutPrefix(rest, "["); ok {
		host, after, closed := strings.Cut(inner, "]")
		ip, err := netip.ParseAddr(host)
		if !closed || err != nil || !ip.Is6() || ip.Zone() != "" {
			return Destination{}, ErrDestination
		}
		d.Host = host
		if after != "" {
			if port, hasPort = strings.CutPrefix(after, ":"); !hasPort {
				return Destination{}, ErrDestination
			}
		}
	} else {
		d.Host, port, hasPort = strings.Cut(rest, ":")
		if !hostRE.MatchString(d.Host) {
			return Destination{}, ErrDestination
		}
	}
	if hasPort {
		if n, err := strconv.Atoi(port); err != nil || !portRE.MatchString(port) || n > 65535 {
			return Destination{}, ErrDestination
		}
		d.Port = port
	}
	return d, nil
}

// Args are ssh's last options and the destination, after `--`. The port goes
// in -p: an ssh:// address would not take an IPv6 one.
func (d Destination) Args() []string {
	dest := d.Host
	if d.User != "" {
		dest = d.User + "@" + dest
	}
	if d.Port != "" {
		return []string{"-p", d.Port, "--", dest}
	}
	return []string{"--", dest}
}

// Command is the line that connects to a server from a terminal. Its parts
// need no quoting: ParseDestination took them.
func Command(dest string) string {
	d, err := ParseDestination(dest)
	if err != nil {
		return "ssh"
	}
	// The destination never starts with a dash: `--` would only be noise.
	return "ssh " + strings.Replace(strings.Join(d.Args(), " "), "-- ", "", 1)
}
