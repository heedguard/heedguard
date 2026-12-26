// Package sshconf reads what the user's SSH configuration says about a host
// alias, through `ssh -G`, so that HeedGuard connects exactly as the user's
// own ssh would. It never parses ~/.ssh/config itself: Include,
// Match and wildcards are ssh's business.
package sshconf

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// Host is what ssh would use for an alias.
type Host struct {
	Alias        string // as the user wrote it, user and port included
	HostName     string
	User         string
	Port         string
	ProxyJump    string
	ProxyCommand string
	// Prompts says why connecting may ask the user to approve it (a
	// dialog, Touch ID or a touch of a security key); empty when nothing
	// in the configuration suggests it. See Prompts.
	Prompts []string
	// NotConfigured means no block of the SSH configuration names the
	// host: ssh takes it as a host name, which is also what happens to a
	// mistyped alias.
	NotConfigured bool
}

// Via names the proxy the connection goes through, or "".
func (h Host) Via() string {
	switch {
	case h.ProxyJump != "":
		return "ProxyJump " + h.ProxyJump
	case h.ProxyCommand != "":
		return "ProxyCommand " + h.ProxyCommand
	}
	return ""
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// probe is an alias nobody defines. What ssh -G says for it is what the
// configuration says for any host: the defaults and Host * blocks.
const probe = "heedguard-probe-unconfigured"

// Run executes `ssh -G` for a destination as the user writes it and returns
// its output; a seam for tests.
var Run = func(ctx context.Context, dest string) ([]byte, error) {
	d, err := ParseDestination(dest)
	if err != nil {
		return nil, err
	}
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh", append([]string{"-G"}, d.Args()...)...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if len(msg) > 200 {
			msg = msg[:200]
		}
		if msg == "" {
			msg = err.Error()
		}
		return nil, errors.New(msg)
	}
	return out.Bytes(), nil
}

// Resolve returns what ssh would use for a destination: an alias, or
// [user@]server[:port].
func Resolve(dest string) (Host, error) {
	d, err := ParseDestination(dest)
	if err != nil {
		return Host{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got, err := Run(ctx, dest)
	if err != nil {
		return Host{}, fmt.Errorf("ssh -G %s: %w", dest, err)
	}
	// The same user and port, so that only the host can differ.
	other := probe
	if d.User != "" {
		other = d.User + "@" + other
	}
	if d.Port != "" {
		other += ":" + d.Port
	}
	base, err := Run(ctx, other)
	if err != nil {
		return Host{}, fmt.Errorf("ssh -G: %w", err)
	}
	r := parse(got, "")
	return Host{Alias: dest, NotConfigured: equal(parse(got, d.Host), parse(base, probe)), HostName: first(r, "hostname"), User: first(r, "user"), Port: first(r, "port"),
		ProxyJump: first(r, "proxyjump"), ProxyCommand: first(r, "proxycommand"), Prompts: prompts(r)}, nil
}

// Prompts says why connecting to a server may ask the user to approve it,
// from what `ssh -G` says. BatchMode stops ssh from
// asking at the terminal, not an agent from showing a dialog or a key
// from waiting for a touch, so an unattended scan must not read these.
// The macOS agent with `ssh-add -c` cannot be seen from the configuration.
func Prompts(dest string) ([]string, error) {
	if _, err := ParseDestination(dest); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := Run(ctx, dest)
	if err != nil {
		return nil, fmt.Errorf("ssh -G %s: %w", dest, err)
	}
	return prompts(parse(out, "")), nil
}

// Home and ReadFile are the user's home and os.ReadFile; seams for tests.
var (
	Home     = os.UserHomeDir
	ReadFile = os.ReadFile
)

// prompts reads the risks out of ssh -G's options.
func prompts(r map[string][]string) []string {
	var out []string
	for _, a := range r["identityagent"] {
		switch l := strings.ToLower(a); {
		case strings.Contains(l, "1password"):
			out = append(out, "its SSH agent is 1Password's, which asks to approve each use")
		case strings.Contains(l, "secretive"):
			out = append(out, "its SSH agent is Secretive's, which can ask for Touch ID on each use")
		}
	}
	for _, f := range r["identityfile"] {
		if securityKey(f) {
			out = append(out, "its key "+f+" is on a security key, which waits for a touch")
			break
		}
	}
	if p := first(r, "securitykeyprovider"); p != "" && p != "internal" && p != "$SSH_SK_PROVIDER" {
		out = append(out, "it uses the security key provider "+p)
	}
	return out
}

// securityKey says whether an identity file that exists is an sk- key,
// from its public half, or from its name when that is missing. ssh -G
// lists the default files whether they exist or not.
func securityKey(f string) bool {
	home, err := Home()
	if err != nil {
		return false
	}
	path := f
	switch {
	case strings.HasPrefix(f, "~/"):
		path = home + f[1:]
	case strings.HasPrefix(f, "%d/"):
		path = home + f[2:]
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "%") {
		return false
	}
	if _, err := ReadFile(path); err != nil {
		return false
	}
	if pub, err := ReadFile(path + ".pub"); err == nil {
		return bytes.HasPrefix(bytes.TrimSpace(pub), []byte("sk-"))
	}
	return strings.HasSuffix(path, "_sk") || strings.HasSuffix(path, "-sk")
}

// parse reads `key value` lines into a map. With an alias, the alias itself
// is replaced, so that tokens such as %h compare equal between the alias and
// the probe.
func parse(out []byte, alias string) map[string][]string {
	m := map[string][]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		if k == "" {
			continue
		}
		if alias != "" {
			v = strings.ReplaceAll(v, alias, "\x00")
		}
		m[strings.ToLower(k)] = append(m[strings.ToLower(k)], v)
	}
	return m
}

func equal(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		vb, ok := b[k]
		if !ok || strings.Join(va, "\n") != strings.Join(vb, "\n") {
			return false
		}
	}
	return true
}

func first(m map[string][]string, k string) string {
	v := m[k]
	if len(v) == 0 || v[0] == "none" {
		return ""
	}
	return v[0]
}
