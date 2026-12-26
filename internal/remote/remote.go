// Package remote reads servers over SSH without installing anything on them.
// It runs the system's ssh with forced options and sends a
// fixed script, built only from this package's catalogue, to /bin/sh on the
// server: nothing the user or a server supplied ever becomes part of a
// command. What comes back is untrusted: it is split into sections by
// a random marker and capped in size and time.
package remote

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/heedguard/heedguard/internal/inventory"
	"github.com/heedguard/heedguard/internal/sshconf"
)

// Item is one read from the catalogue. Script is fixed shell, written here.
type Item struct {
	Name   string
	Script string
}

// Catalogue is every read HeedGuard may run on a server. Packages and
// posture add theirs here; nothing else can be sent.
var Catalogue = map[string]Item{
	"os-release": {Name: "os-release", Script: "cat /etc/os-release"},
	// Package databases: whichever the server has answers.
	"dpkg": {Name: "dpkg", Script: "cat " + inventory.DpkgStatus},
	"rpm":  {Name: "rpm", Script: "command -v rpm >/dev/null && rpm -qa --qf '" + inventory.RPMQueryFormat + "'"},
	"apk":  {Name: "apk", Script: "cat " + inventory.ApkInstalled},
	// Exposure, all readable without root: the listening sockets,
	// the port this connection reached sshd on, each process's user and
	// systemd unit, the running services with their executable and its
	// package, and systemd's socket units.
	"net":            {Name: "net", Script: "grep -H . /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; true"},
	"ssh-connection": {Name: "ssh-connection", Script: `printf '%s\n' "$SSH_CONNECTION"`},
	"proc-uids":      {Name: "proc-uids", Script: "grep -H '^Uid:' /proc/[0-9]*/status; true"},
	"proc-units":     {Name: "proc-units", Script: "grep -H -E '^(0::|[0-9]+:name=systemd:)' /proc/[0-9]*/cgroup; true"},
	"units":          {Name: "units", Script: "[ -d /run/systemd/system ] && systemctl show --type=service --state=running -p Id,ExecStart --no-pager"},
	"socket-units":   {Name: "socket-units", Script: "[ -d /run/systemd/system ] && systemctl list-sockets --no-legend --no-pager --full"},
	"unit-owners":    {Name: "unit-owners", Script: unitOwners},
	// Posture, all readable without root.
	"apt-periodic":  {Name: "apt-periodic", Script: "command -v apt-config >/dev/null && apt-config dump APT::Periodic::Unattended-Upgrade"},
	"dnf-automatic": {Name: "dnf-automatic", Script: "cat /etc/dnf/automatic.conf /etc/dnf/dnf5-plugins/automatic.conf; true"},
	"unit-states":   {Name: "unit-states", Script: unitStates},
	"sshd-config":   {Name: "sshd-config", Script: sshdConfig},
	"firewall":      {Name: "firewall", Script: "sed 's/^/ufw /' /etc/ufw/ufw.conf; for f in /etc/runlevels/*/*; do [ -e \"$f\" ] && printf 'rc %s\\n' \"${f##*/}\"; done; true"},
	"reboot":        {Name: "reboot", Script: reboot},
	"distro-info":   {Name: "distro-info", Script: "grep -H . /usr/share/distro-info/debian.csv /usr/share/distro-info/ubuntu.csv; true"},
	"uname":         {Name: "uname", Script: "uname -r"},
}

// unitStates prints "unit is-enabled is-active" for the units the posture
// rules look at; nothing without systemd.
const unitStates = `[ -d /run/systemd/system ] || exit 0
for u in apt-daily-upgrade.timer unattended-upgrades.service dnf-automatic.timer dnf-automatic-install.timer ufw.service firewalld.service nftables.service netfilter-persistent.service; do
  printf '%s %s %s\n' "$u" "$(systemctl is-enabled "$u" 2>/dev/null)" "$(systemctl is-active "$u" 2>/dev/null)"
done`

// sshdConfig prints sshd_config ("F path", its lines as "L …", or "U" when
// it cannot be read) and, for each Include pattern of it ("I pattern"),
// the files the pattern matches, in sshd's order. A pattern in a folder
// that cannot be listed is a file that cannot be read. The patterns come
// from the server's own file; globbing is off except to expand them.
const sshdConfig = `f=/etc/ssh/sshd_config
[ -e "$f" ] || exit 0
printf 'F %s\n' "$f"
if [ -r "$f" ]; then sed 's/^/L /' "$f"; else echo U; exit 0; fi
set -f
pats=$(sed -n 's/^[[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]=][[:space:]]*//p' "$f")
for p in $pats; do
  printf 'I %s\n' "$p"
  case $p in /*) q=$p ;; *) q=/etc/ssh/$p ;; esac
  d=${q%/*}
  if ! [ -r "$d" ] || ! [ -x "$d" ]; then printf 'F %s\nU\n' "$q"; continue; fi
  set +f
  for g in $q; do
    [ -e "$g" ] || continue
    printf 'F %s\n' "$g"
    if [ -r "$g" ]; then sed 's/^/L /' "$g"; else echo U; fi
  done
  set -f
done
exit 0`

// reboot says whether a reboot is pending: "required" and the packages
// that asked for it, "none" on Debian's family without the flag, or
// needs-restarting's exit status on Red Hat's.
const reboot = `if [ -e /var/run/reboot-required ]; then echo required; cat /var/run/reboot-required.pkgs 2>/dev/null
elif [ -d /var/lib/dpkg ]; then echo none
elif command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1; echo "needs-restarting $?"
fi
exit 0`

// unitOwners prints each running service's executable ("P path") and the
// packages that own it: dpkg-query's own lines ("D pkg: path"), in one
// call because each costs a quarter of a second on a Raspberry Pi, or for
// rpm the file asked ("F path") and its owners ("R name"). A path under
// /usr is also asked without it, for lists that predate merged /usr. Paths
// come from the server's own units; one with glob characters, which
// dpkg-query would expand, is skipped, and so is globbing in the shell.
const unitOwners = `[ -d /run/systemd/system ] || exit 0
set -f
paths=$(systemctl show --type=service --state=running -p ExecStart --value --no-pager | sed -n 's/^{ path=\([^ ;]*\) ;.*/\1/p' | sort -u)
set --
for p in $paths; do
  case $p in /*) ;; *) continue ;; esac
  case $p in *[*?[]*) continue ;; esac
  printf 'P %s\n' "$p"
  set -- "$@" "$p"
  [ "${p#/usr/}" != "$p" ] && set -- "$@" "${p#/usr}"
done
[ $# -gt 0 ] || exit 0
if command -v dpkg-query >/dev/null 2>&1; then
  dpkg-query -S "$@" 2>/dev/null | sed 's/^/D /'
elif command -v rpm >/dev/null 2>&1; then
  for q in "$@"; do
    n=$(rpm -qf --qf '%{NAME}\n' -- "$q" 2>/dev/null) && printf 'F %s\n' "$q" && printf '%s\n' "$n" | sed 's/^/R /'
  done
fi
exit 0`

// InventoryItems are the reads a server's package inventory needs, its
// exposure included.
var InventoryItems = []string{"os-release", "dpkg", "rpm", "apk", "net", "ssh-connection", "proc-uids", "proc-units", "units", "socket-units", "unit-owners",
	"apt-periodic", "dnf-automatic", "unit-states", "sshd-config", "firewall", "reboot", "distro-info", "uname"}

// Inventory reads a server's installed packages: one connection,
// then the parsers of internal/inventory on this Mac. A transport failure
// comes back as the Error, with no inventory.
func Inventory(ctx context.Context, alias string) (*inventory.Result, *inventory.Distro, *Error) {
	r := Read(ctx, alias, InventoryItems)
	if r.Err != nil {
		return nil, nil, r.Err
	}
	secs := map[string][]byte{}
	for name, s := range r.Sections {
		if s.Status == 0 {
			secs[name] = s.Output
		}
	}
	res, d := inventory.Server(secs)
	return res, d, nil
}

// Limits for one server.
var (
	Timeout   = 60 * time.Second // the whole connection, authentication included
	MaxOutput = 64 << 20         // bytes of stdout
	SSH       = "/usr/bin/ssh"
)

// Options are forced on every connection, whatever the user's configuration
// says. UpdateHostKeys=no keeps ssh from rewriting known_hosts.
var Options = []string{
	"-T",
	"-o", "BatchMode=yes",
	"-o", "ForwardAgent=no",
	"-o", "ForwardX11=no",
	"-o", "ClearAllForwardings=yes",
	"-o", "PermitLocalCommand=no",
	"-o", "ControlMaster=no",
	"-o", "ControlPath=none",
	"-o", "UpdateHostKeys=no",
	"-o", "ConnectTimeout=15",
}

// RemoteCommand is what the server's login shell runs: a POSIX shell reading
// the script from stdin, so the script needs no quoting.
const RemoteCommand = "/bin/sh -s"

// Section is one item's output.
type Section struct {
	Output []byte
	Status int // the item's exit status on the server
}

// Result is what one server gave.
type Result struct {
	Alias    string
	Sections map[string]Section
	Err      *Error
	Took     time.Duration
}

// Kind classifies a failure; each has its step for the user.
type Kind string

const (
	KeyRejected    Kind = "key_rejected"
	AgentEmpty     Kind = "agent_empty"
	NoAgent        Kind = "no_agent"
	HostKeyUnknown Kind = "host_key_unknown"
	HostKeyChanged Kind = "host_key_changed"
	Unresolvable   Kind = "unresolvable"
	Unreachable    Kind = "unreachable"
	TimedOut       Kind = "timeout"
	TooLarge       Kind = "too_large"
	BadOutput      Kind = "bad_output"
	Other          Kind = "other"
)

// Error is a failed read, with what to do about it.
type Error struct {
	Kind   Kind
	Alias  string
	Detail string // ssh's message, cleaned, at most 200 characters
}

func (e *Error) Error() string { return e.Alias + ": " + e.Step() }

// Retry says whether the failure can cure itself, so the next scheduled scan
// may well succeed. The rest need the user, and their text never says
// "will retry".
func (e *Error) Retry() bool {
	switch e.Kind {
	case Unresolvable, Unreachable, TimedOut:
		return true
	}
	return false
}

// Step is the message, with the concrete thing to do.
func (e *Error) Step() string {
	ssh := sshconf.Command(e.Alias)
	switch e.Kind {
	case KeyRejected:
		return fmt.Sprintf("the server refused your SSH keys. Check that `%s` connects without asking for anything.", ssh)
	case AgentEmpty:
		return "your SSH agent has no keys loaded, as happens after a restart. Run `ssh-add --apple-use-keychain` with your key once, so macOS loads it at login."
	case NoAgent:
		return "no SSH agent is available, and scheduled scans cannot type a passphrase. Load your key with `ssh-add --apple-use-keychain`."
	case HostKeyUnknown:
		return fmt.Sprintf("the server is not in ~/.ssh/known_hosts. Connect once with `%s` and check its fingerprint.", ssh)
	case HostKeyChanged:
		return fmt.Sprintf("the server's host key has changed. It may have been reinstalled, or someone may be in the middle: check with whoever runs it before you connect with `%s` again.", ssh)
	case Unresolvable:
		return "its host name does not resolve right now. HeedGuard will try again at the next scan."
	case Unreachable:
		return "it cannot be reached right now. HeedGuard will try again at the next scan."
	case TimedOut:
		return fmt.Sprintf("it took more than %s. HeedGuard will try again at the next scan.", Timeout)
	case TooLarge:
		return fmt.Sprintf("it sent more than %d MiB, so nothing was read from it.", MaxOutput>>20)
	case BadOutput:
		return "its answer was not in the expected form, so nothing was read from it."
	}
	if e.Detail != "" {
		return "ssh failed: " + e.Detail
	}
	return "ssh failed."
}

// agentKeys says whether the SSH agent holds keys: 0 none, 1 some, -1 no
// agent. A seam for the tests.
var agentKeys = func() int {
	err := exec.Command("/usr/bin/ssh-add", "-l").Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 1
	case errors.As(err, &ee) && ee.ExitCode() == 1:
		return 0
	}
	return -1
}

// ReadAll reads every server in parallel, each within its own Timeout, so a
// slow one delays nobody else. Run it outside the store's write lock.
func ReadAll(ctx context.Context, aliases []string, items []string) []Result {
	out := make([]Result, len(aliases))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, a := range aliases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = Read(ctx, a, items)
		}()
	}
	wg.Wait()
	return out
}

// Read runs the named catalogue items on one server.
func Read(ctx context.Context, alias string, items []string) Result {
	start := time.Now()
	r := Result{Alias: alias}
	fail := func(k Kind, detail string) Result {
		r.Err, r.Took = &Error{Kind: k, Alias: alias, Detail: detail}, time.Since(start)
		return r
	}
	dest, err := sshconf.ParseDestination(alias)
	if err != nil {
		return fail(Other, err.Error())
	}
	nonce, script, err := Script(items)
	if err != nil {
		return fail(Other, err.Error())
	}

	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, SSH, Args(dest)...)
	cmd.Stdin = strings.NewReader(script)
	stdout := &capped{max: MaxOutput}
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = stdout, &limited{w: &stderr, n: 64 << 10}
	// Its own process group, so a ProxyCommand dies with it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()

	switch {
	case stdout.over:
		return fail(TooLarge, "")
	case ctx.Err() == context.DeadlineExceeded:
		return fail(TimedOut, "")
	case ctx.Err() != nil:
		return fail(Other, "cancelled")
	case err != nil:
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 255 {
			k, detail := classify(stderr.String())
			return fail(k, detail)
		}
		// The script itself always exits 0; anything else is not our shell.
		return fail(BadOutput, clean(stderr.String()))
	}
	secs, err := Split(stdout.buf.Bytes(), nonce, items)
	if err != nil {
		return fail(BadOutput, err.Error())
	}
	r.Sections, r.Took = secs, time.Since(start)
	return r
}

// Args is ssh's command line for a server: the forced options, the port if
// the user gave one, then -- and the destination, then the fixed remote
// command.
func Args(d sshconf.Destination) []string {
	return append(append(slices.Clone(Options), d.Args()...), RemoteCommand)
}

// Script builds the script for the items, framed by a fresh random marker.
func Script(items []string) (string, string, error) {
	if len(items) == 0 {
		return "", "", errors.New("nothing to read")
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	nonce := hex.EncodeToString(b)
	var s strings.Builder
	s.WriteString("LC_ALL=C; export LC_ALL\n")
	for _, name := range items {
		it, ok := Catalogue[name]
		if !ok {
			return "", "", fmt.Errorf("%q is not in the catalogue", name)
		}
		fmt.Fprintf(&s, "printf '\\n%s begin %s\\n'\n( %s ) 2>/dev/null </dev/null\nprintf '\\n%s end %s %%d\\n' $?\n",
			nonce, it.Name, it.Script, nonce, it.Name)
	}
	s.WriteString("exit 0\n")
	return nonce, s.String(), nil
}

// Split cuts the output into the sections the script framed, in order. A
// marker that is missing, repeated or out of place rejects the whole answer.
func Split(out []byte, nonce string, items []string) (map[string]Section, error) {
	secs := map[string]Section{}
	rest := out
	for _, name := range items {
		begin := []byte("\n" + nonce + " begin " + name + "\n")
		i := bytes.Index(rest, begin)
		if i < 0 {
			return nil, fmt.Errorf("no section %s", name)
		}
		if bytes.Contains(rest[:i], []byte(nonce)) {
			return nil, fmt.Errorf("stray marker before %s", name)
		}
		rest = rest[i+len(begin):]
		endMark := []byte("\n" + nonce + " end " + name + " ")
		j := bytes.Index(rest, endMark)
		if j < 0 {
			return nil, fmt.Errorf("section %s does not end", name)
		}
		body := rest[:j]
		if bytes.Contains(body, []byte(nonce)) {
			return nil, fmt.Errorf("stray marker in %s", name)
		}
		rest = rest[j+len(endMark):]
		line, after, ok := bytes.Cut(rest, []byte("\n"))
		if !ok {
			return nil, fmt.Errorf("section %s has no status", name)
		}
		st, err := strconv.Atoi(string(line))
		if err != nil || st < 0 || st > 255 {
			return nil, fmt.Errorf("section %s: bad status", name)
		}
		secs[name] = Section{Output: body, Status: st}
		rest = after
	}
	if bytes.Contains(rest, []byte(nonce)) {
		return nil, errors.New("stray marker at the end")
	}
	return secs, nil
}

// classify reads ssh's stderr (exit 255) into a kind.
func classify(stderr string) (Kind, string) {
	s := stderr
	detail := clean(s)
	has := func(sub ...string) bool {
		for _, x := range sub {
			if strings.Contains(s, x) {
				return true
			}
		}
		return false
	}
	switch {
	case has("REMOTE HOST IDENTIFICATION HAS CHANGED", "Host key for", "HOST KEY HAS CHANGED"):
		return HostKeyChanged, detail
	case has("Host key verification failed", "No ED25519 host key is known", "No RSA host key is known", "No ECDSA host key is known", "host key is known for"):
		return HostKeyUnknown, detail
	case has("Could not resolve hostname", "nodename nor servname", "Name or service not known"):
		return Unresolvable, detail
	case has("Connection refused", "Connection timed out", "Operation timed out", "No route to host", "Network is unreachable", "Connection reset", "Connection closed by", "kex_exchange_identification"):
		return Unreachable, detail
	case has("Permission denied", "Too many authentication failures"):
		switch agentKeys() {
		case 0:
			return AgentEmpty, detail
		case -1:
			return NoAgent, detail
		}
		return KeyRejected, detail
	}
	return Other, detail
}

// clean keeps the last meaningful line of ssh's stderr, printable, short.
func clean(s string) string {
	var last string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l != "" && !strings.HasPrefix(l, "@") && !strings.HasPrefix(l, "Warning:") {
			last = l
		}
	}
	last = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, last)
	if r := []rune(last); len(r) > 200 {
		last = string(r[:200])
	}
	return last
}

// capped keeps at most max bytes and notes when more came.
type capped struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		c.over = true
		return 0, errors.New("output too large")
	}
	return c.buf.Write(p)
}

// limited drops what goes past n bytes, without failing the command.
type limited struct {
	w io.Writer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(len(p), l.n)
		l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}
