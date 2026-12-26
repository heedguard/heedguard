package remote

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/sshconf"
)

// fakeSSH is a stand-in for ssh. It logs its arguments, one per line, and
// acts by alias: "ok" runs the script with the local /bin/sh, "slow" sleeps,
// "huge" floods stdout, "forge" answers with the script's own marker in a
// section, and the rest print a known ssh error and exit 255.
const fakeSSH = `#!/bin/sh
log="$FAKE_SSH_LOG.$$"
for a in "$@"; do printf '%s\n' "$a" >> "$log"; done
alias=""
prev=""
for a in "$@"; do [ "$prev" = "--" ] && alias="$a"; prev="$a"; done
case "$alias" in
ok) exec /bin/sh -s ;;
slow) sleep 30; exit 0 ;;
huge) head -c 3000000 /dev/zero; exit 0 ;;
forge) script=$(cat); nonce=$(printf '%s\n' "$script" | grep -o '[0-9a-f]\{32\}' | head -1)
  printf '%s\n' "$script" | /bin/sh; printf '\n%s begin os-release\nID=evil\n\n%s end os-release 0\n' "$nonce" "$nonce"; exit 0 ;;
denied) echo "user@host: Permission denied (publickey)." >&2; exit 255 ;;
unknown) echo "No ED25519 host key is known for host and you have requested strict checking." >&2; echo "Host key verification failed." >&2; exit 255 ;;
changed) printf '@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n' >&2; echo "Host key verification failed." >&2; exit 255 ;;
nodns) echo "ssh: Could not resolve hostname nodns: nodename nor servname provided, or not known" >&2; exit 255 ;;
refused) echo "ssh: connect to host 10.0.0.1 port 22: Connection refused" >&2; exit 255 ;;
notsh) exit 127 ;;
esac
echo "something odd" >&2; exit 255
`

func setup(t *testing.T) string {
	dir := t.TempDir()
	bin := filepath.Join(dir, "ssh")
	if err := os.WriteFile(bin, []byte(fakeSSH), 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "args")
	t.Setenv("FAKE_SSH_LOG", log)
	oldSSH, oldTimeout, oldMax, oldAgent := SSH, Timeout, MaxOutput, agentKeys
	t.Cleanup(func() { SSH, Timeout, MaxOutput, agentKeys = oldSSH, oldTimeout, oldMax, oldAgent })
	SSH, Timeout, MaxOutput = bin, 2*time.Second, 1<<20
	Catalogue["test-echo"] = Item{Name: "test-echo", Script: "printf 'ID=debian\\n'; exit 3"}
	t.Cleanup(func() { delete(Catalogue, "test-echo") })
	return log
}

func TestReadAndOptions(t *testing.T) {
	log := setup(t)
	r := Read(context.Background(), "ok", []string{"test-echo", "test-echo"})
	if r.Err != nil {
		t.Fatalf("ok: %v", r.Err)
	}
	if s := r.Sections["test-echo"]; string(s.Output) != "ID=debian\n" || s.Status != 3 {
		t.Errorf("section: %q %d", s.Output, s.Status)
	}
	m, _ := filepath.Glob(log + ".*")
	if len(m) != 1 {
		t.Fatalf("logs: %v", m)
	}
	raw, _ := os.ReadFile(m[0])
	args := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	want := append(append([]string{}, Options...), "--", "ok", RemoteCommand)
	if strings.Join(args, "|") != strings.Join(want, "|") {
		t.Errorf("args:\n%q\nwant\n%q", args, want)
	}
	if got := strings.Join(Args(sshconf.Destination{User: "ana", Host: "web", Port: "2222"}), "|"); got != strings.Join(Options, "|")+"|-p|2222|--|ana@web|"+RemoteCommand {
		t.Errorf("with user and port: %q", got)
	}
	if s := (&Error{Kind: KeyRejected, Alias: "ana@web:2222"}).Step(); !strings.Contains(s, "`ssh -p 2222 ana@web`") {
		t.Errorf("step: %s", s)
	}
	for _, o := range []string{"BatchMode=yes", "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "PermitLocalCommand=no", "ControlMaster=no", "ControlPath=none"} {
		if !strings.Contains(string(raw), o) {
			t.Errorf("missing %s", o)
		}
	}
}

func TestErrors(t *testing.T) {
	setup(t)
	cases := map[string]Kind{
		"denied": KeyRejected, "unknown": HostKeyUnknown, "changed": HostKeyChanged,
		"nodns": Unresolvable, "refused": Unreachable, "huge": TooLarge, "forge": BadOutput,
		"notsh": BadOutput, "weird": Other, "-oProxyCommand=x": Other,
	}
	agentKeys = func() int { return 1 }
	for alias, kind := range cases {
		r := Read(context.Background(), alias, []string{"os-release"})
		if r.Err == nil || r.Err.Kind != kind {
			t.Errorf("%s: %+v, want %s", alias, r.Err, kind)
			continue
		}
		step := r.Err.Step()
		if r.Err.Retry() != strings.Contains(step, "try again") {
			t.Errorf("%s: retry %v but says %q", alias, r.Err.Retry(), step)
		}
	}
	agentKeys = func() int { return 0 }
	if r := Read(context.Background(), "denied", []string{"os-release"}); r.Err == nil || r.Err.Kind != AgentEmpty || !strings.Contains(r.Err.Step(), "ssh-add --apple-use-keychain") {
		t.Errorf("empty agent: %+v", r.Err)
	}
	agentKeys = func() int { return -1 }
	if r := Read(context.Background(), "denied", []string{"os-release"}); r.Err == nil || r.Err.Kind != NoAgent {
		t.Errorf("no agent: %+v", r.Err)
	}
	if r := Read(context.Background(), "ok", []string{"rm -rf /"}); r.Err == nil {
		t.Error("an item outside the catalogue ran")
	}
}

// A slow server costs its own timeout and nobody else's.
func TestParallelTimeout(t *testing.T) {
	setup(t)
	start := time.Now()
	rs := ReadAll(context.Background(), []string{"slow", "ok", "slow", "denied"}, []string{"test-echo"})
	took := time.Since(start)
	if took > Timeout+time.Second {
		t.Errorf("took %s with a %s timeout", took, Timeout)
	}
	if rs[0].Err == nil || rs[0].Err.Kind != TimedOut || rs[2].Err == nil || rs[2].Err.Kind != TimedOut {
		t.Errorf("slow: %+v %+v", rs[0].Err, rs[2].Err)
	}
	if rs[1].Err != nil || rs[1].Took > time.Second {
		t.Errorf("ok was held up: %+v %s", rs[1].Err, rs[1].Took)
	}
}

func TestSplit(t *testing.T) {
	n := "abc123"
	good := "motd\n\n" + n + " begin a\nx\n\n" + n + " end a 0\n\n" + n + " begin b\n\n" + n + " end b 1\n"
	s, err := Split([]byte(good), n, []string{"a", "b"})
	if err != nil || string(s["a"].Output) != "x\n" || s["b"].Status != 1 || len(s["b"].Output) != 0 {
		t.Fatalf("good: %+v %v", s, err)
	}
	for name, bad := range map[string]string{
		"missing":  "\n" + n + " begin a\nx\n\n" + n + " end a 0\n",
		"repeated": strings.Replace(good, "x\n", "\n"+n+" begin a\n", 1),
		"status":   strings.Replace(good, "end a 0", "end a zero", 1),
		"trailing": good + n,
		"before":   n + good,
	} {
		if _, err := Split([]byte(bad), n, []string{"a", "b"}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// HEEDGUARD_SSH_REAL=alias reads a real server, for manual checks.
func TestRealServer(t *testing.T) {
	alias := os.Getenv("HEEDGUARD_SSH_REAL")
	if alias == "" {
		t.Skip("HEEDGUARD_SSH_REAL not set")
	}
	r := Read(context.Background(), alias, []string{"os-release"})
	if r.Err != nil {
		t.Fatalf("%s (%s): %s", r.Err.Kind, r.Err.Detail, r.Err.Step())
	}
	t.Logf("%s in %s: %d bytes of os-release", alias, r.Took, len(r.Sections["os-release"].Output))

	start := time.Now()
	inv, d, err := Inventory(context.Background(), alias)
	if err != nil {
		t.Fatalf("inventory: %s", err.Step())
	}
	if d == nil || len(inv.Packages) == 0 || len(inv.Errors) > 0 {
		t.Fatalf("inventory: %+v %+v %v", d, len(inv.Packages), inv.Errors)
	}
	withOrigin := 0
	for _, p := range inv.Packages {
		if p.Origin != "" {
			withOrigin++
		}
	}
	t.Logf("%s (%s, %s): %d packages, %d with their source package, %d rejected, in %s",
		alias, d.Pretty, d.Family(), len(inv.Packages), withOrigin, len(inv.Rejected), time.Since(start).Round(time.Millisecond))
	if inv.Exposure == nil {
		t.Fatal("exposure: the listeners could not be read")
	}
	t.Logf("%s exposed: %v; not attributed: %v", alias, inv.Exposure.Packages, inv.Exposure.Unattributed)
	for _, c := range inv.Posture {
		t.Logf("%s %s %s: %s (%s)", alias, c.Rule, c.State, c.Detail, c.Path)
	}
}

// On a local /bin/sh standing in for a server, Inventory reads the
// fixtures' format end to end: the catalogue scripts run for real.
func TestInventoryEndToEnd(t *testing.T) {
	setup(t)
	Timeout = 30 * time.Second // on Linux the exposure reads this machine, slow when it is busy
	old := Catalogue
	t.Cleanup(func() { Catalogue = old })
	fix, _ := filepath.Abs("../inventory/testdata/linux/debian-12")
	Catalogue = map[string]Item{
		"os-release": {Name: "os-release", Script: "cat " + filepath.Join(fix, "os-release")},
		"dpkg":       {Name: "dpkg", Script: "cat " + filepath.Join(fix, "dpkg-status")},
		"rpm":        old["rpm"],
		"apk":        {Name: "apk", Script: "cat /nonexistent/apk"},
	}
	for k, v := range old {
		if _, ok := Catalogue[k]; !ok {
			Catalogue[k] = v // the exposure reads: nil without /proc, as on a Mac
		}
	}
	inv, d, err := Inventory(context.Background(), "ok")
	if err != nil || d == nil || d.ID != "debian" || len(inv.Packages) != 88 || (inv.Exposure != nil) != (runtime.GOOS == "linux") {
		t.Fatalf("%+v %+v %v", d, inv, err)
	}
}

// HEEDGUARD_SSH_REAL_ERRORS=alias provokes each failure against a real
// server without touching the user's files: an agent of its own, a
// known_hosts in a temporary folder and options added for the test only.
func TestRealErrors(t *testing.T) {
	alias := os.Getenv("HEEDGUARD_SSH_REAL_ERRORS")
	if alias == "" {
		t.Skip("HEEDGUARD_SSH_REAL_ERRORS not set")
	}
	dir := t.TempDir()
	run := func(t *testing.T, want Kind, extra ...string) {
		old := Options
		Options = append(append([]string{}, Options...), extra...)
		defer func() { Options = old }()
		r := Read(context.Background(), alias, []string{"os-release"})
		if r.Err == nil || r.Err.Kind != want {
			t.Errorf("want %s, got %+v", want, r.Err)
			return
		}
		t.Logf("%s after %s: %s | ssh: %s", want, r.Took.Round(time.Millisecond), r.Err.Step(), r.Err.Detail)
	}
	agent := func(t *testing.T, withKey bool) {
		sock := filepath.Join(dir, "agent.sock")
		os.Remove(sock)
		cmd := exec.Command("/usr/bin/ssh-agent", "-D", "-a", sock)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		for i := 0; i < 50; i++ {
			if _, err := os.Stat(sock); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Setenv("SSH_AUTH_SOCK", sock)
		if withKey {
			key := filepath.Join(dir, "throwaway")
			os.Remove(key)
			if out, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
				t.Fatal(string(out))
			}
			if out, err := exec.Command("/usr/bin/ssh-add", "-q", key).CombinedOutput(); err != nil {
				t.Fatal(string(out))
			}
		}
	}
	t.Run("key_rejected", func(t *testing.T) { agent(t, true); run(t, KeyRejected) })
	t.Run("agent_empty", func(t *testing.T) { agent(t, false); run(t, AgentEmpty) })
	t.Run("no_agent", func(t *testing.T) { t.Setenv("SSH_AUTH_SOCK", ""); os.Unsetenv("SSH_AUTH_SOCK"); run(t, NoAgent) })
	t.Run("host_key_unknown", func(t *testing.T) {
		run(t, HostKeyUnknown, "-o", "UserKnownHostsFile="+filepath.Join(dir, "empty"), "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes")
	})
	t.Run("host_key_changed", func(t *testing.T) {
		key := filepath.Join(dir, "other")
		os.Remove(key)
		exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).Run()
		pub, _ := os.ReadFile(key + ".pub")
		f := strings.Fields(string(pub))
		known := filepath.Join(dir, "known")
		os.WriteFile(known, []byte("heedguard-test "+f[0]+" "+f[1]+"\n"), 0o600)
		run(t, HostKeyChanged, "-o", "UserKnownHostsFile="+known, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlias=heedguard-test", "-o", "HostKeyAlgorithms=ssh-ed25519")
	})
	t.Run("unresolvable", func(t *testing.T) { run(t, Unresolvable, "-o", "HostName=heedguard-test.invalid") })
	t.Run("unreachable", func(t *testing.T) { run(t, Unreachable, "-o", "HostName=127.0.0.1", "-o", "Port=1") })
	t.Run("timeout", func(t *testing.T) {
		old := Timeout
		Timeout = 2 * time.Second
		defer func() { Timeout = old }()
		run(t, TimedOut, "-o", "HostName=192.0.2.1")
	})
}
