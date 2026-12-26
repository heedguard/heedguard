package sshconf

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// base is what ssh -G prints for any host; configured adds lines per alias.
func fake(configured map[string]string) func(context.Context, string) ([]byte, error) {
	return func(_ context.Context, alias string) ([]byte, error) {
		if strings.HasPrefix(alias, "-") {
			return nil, errors.New("bad alias")
		}
		out := "user ana\nhostname " + alias + "\nport 22\nidentityfile ~/.ssh/id_" + alias + "\nproxyjump none\n"
		return []byte(out + configured[alias]), nil
	}
}

func TestResolve(t *testing.T) {
	old := Run
	t.Cleanup(func() { Run = old })
	Run = fake(map[string]string{
		"web-01":  "identitiesonly yes\n",
		"behind":  "proxycommand ssh -W %h:%p bastion\n",
		"jumping": "",
	})
	// hostname differs from the alias, so it is configured.
	Run = func(f func(context.Context, string) ([]byte, error)) func(context.Context, string) ([]byte, error) {
		return func(ctx context.Context, a string) ([]byte, error) {
			b, err := f(ctx, a)
			if a == "jumping" {
				b = []byte(strings.Replace(string(b), "hostname jumping", "hostname 10.0.0.7", 1))
				b = []byte(strings.Replace(string(b), "proxyjump none", "proxyjump bastion", 1))
			}
			return b, err
		}
	}(Run)

	h, err := Resolve("web-01")
	if err != nil || h.HostName != "web-01" || h.User != "ana" || h.Port != "22" || h.Via() != "" {
		t.Errorf("web-01: %+v %v", h, err)
	}
	h, err = Resolve("jumping")
	if err != nil || h.HostName != "10.0.0.7" || h.Via() != "ProxyJump bastion" {
		t.Errorf("jumping: %+v %v", h, err)
	}
	h, err = Resolve("behind")
	if err != nil || h.Via() != "ProxyCommand ssh -W %h:%p bastion" {
		t.Errorf("behind: %+v %v", h, err)
	}
	if h.NotConfigured {
		t.Error("behind is configured")
	}
	// Only the name itself differs (in hostname and in %h tokens): ssh takes
	// it as a host name.
	if h, err := Resolve("nowhere"); err != nil || !h.NotConfigured || h.HostName != "nowhere" {
		t.Errorf("nowhere: %+v %v", h, err)
	}
}

// With ssh itself: the user and the port written win, without an entry in
// the configuration.
func TestResolveWithSSH(t *testing.T) {
	for dest, want := range map[string]Host{
		"ana@heedguard.invalid:2222": {HostName: "heedguard.invalid", User: "ana", Port: "2222"},
		"ana@[2001:db8::1]:2200":     {HostName: "2001:db8::1", User: "ana", Port: "2200"},
	} {
		h, err := Resolve(dest)
		if err != nil || h.Alias != dest || h.HostName != want.HostName || h.User != want.User || h.Port != want.Port {
			t.Errorf("%s: %+v %v", dest, h, err)
		}
	}
}

func TestPrompts(t *testing.T) {
	oldRun, oldHome, oldRead := Run, Home, ReadFile
	t.Cleanup(func() { Run, Home, ReadFile = oldRun, oldHome, oldRead })
	Home = func() (string, error) { return "/Users/ana", nil }
	files := map[string]string{
		"/Users/ana/.ssh/id_ed25519":     "",
		"/Users/ana/.ssh/id_ed25519.pub": "ssh-ed25519 AAAA ana",
		"/Users/ana/.ssh/yubi":           "",
		"/Users/ana/.ssh/yubi.pub":       "sk-ssh-ed25519@openssh.com AAAA ana",
		"/Users/ana/.ssh/id_ecdsa_sk":    "",
		"/Users/ana/keys/plain":          "",
		"/Users/ana/keys/plain.pub":      "ecdsa-sha2-nistp256 AAAA",
	}
	ReadFile = func(p string) ([]byte, error) {
		if c, ok := files[p]; ok {
			return []byte(c), nil
		}
		return nil, errors.New("no such file")
	}
	// The defaults list files that do not exist, sk ones among them.
	defaults := "identityfile ~/.ssh/id_rsa\nidentityfile ~/.ssh/id_ed25519\nidentityfile ~/.ssh/id_ed25519_sk\nsecuritykeyprovider $SSH_SK_PROVIDER\n"
	cases := map[string]struct {
		conf string
		want string
	}{
		"plain":     {defaults, ""},
		"onepass":   {"identityagent \"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock\"\n" + defaults, "1Password"},
		"onepass2":  {"identityagent ~/.1password/agent.sock\n" + defaults, "1Password"},
		"secretive": {"identityagent /Users/ana/Library/Containers/com.maxgoedjen.Secretive.SecretAgent/Data/socket.ssh\n" + defaults, "Secretive"},
		"skpub":     {"identityfile ~/.ssh/yubi\nsecuritykeyprovider $SSH_SK_PROVIDER\n", "security key"},
		"skname":    {"identityfile %d/.ssh/id_ecdsa_sk\n", "security key"},
		"notsk":     {"identityfile /Users/ana/keys/plain\n", ""},
		"provider":  {"identityfile ~/.ssh/id_ed25519\nsecuritykeyprovider /usr/local/lib/libsk.dylib\n", "provider /usr/local/lib/libsk.dylib"},
		"internal":  {"securitykeyprovider internal\n", ""},
		"tokenized": {"identityfile ~/.ssh/%h_sk\n", ""},
		"relative":  {"identityfile id_ecdsa_sk\n", ""},
	}
	Run = func(_ context.Context, alias string) ([]byte, error) {
		return []byte("hostname " + alias + "\n" + cases[alias].conf), nil
	}
	for alias, c := range cases {
		got, err := Prompts(alias)
		if err != nil {
			t.Fatalf("%s: %v", alias, err)
		}
		if c.want == "" && len(got) > 0 || c.want != "" && (len(got) != 1 || !strings.Contains(got[0], c.want)) {
			t.Errorf("%s: %q, want %q", alias, got, c.want)
		}
	}
	if _, err := Prompts("-oProxyCommand=x"); err == nil {
		t.Error("bad alias accepted")
	}
}
