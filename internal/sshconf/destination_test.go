package sshconf

import (
	"strings"
	"testing"
)

func TestParseDestination(t *testing.T) {
	for s, want := range map[string]struct{ args, command string }{
		"web-01":                    {"-- web-01", "ssh web-01"},
		"tkt-tv.local":              {"-- tkt-tv.local", "ssh tkt-tv.local"},
		"db_2":                      {"-- db_2", "ssh db_2"},
		"203.0.113.7:22":            {"-p 22 -- 203.0.113.7", "ssh -p 22 203.0.113.7"},
		"ana@web.example.org":       {"-- ana@web.example.org", "ssh ana@web.example.org"},
		"ana.b@web:65535":           {"-p 65535 -- ana.b@web", "ssh -p 65535 ana.b@web"},
		"[2001:db8::1]":             {"-- 2001:db8::1", "ssh 2001:db8::1"},
		"_backup@[2001:db8::1]:222": {"-p 222 -- _backup@2001:db8::1", "ssh -p 222 _backup@2001:db8::1"},
	} {
		d, err := ParseDestination(s)
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		if got := strings.Join(d.Args(), " "); got != want.args {
			t.Errorf("%q: args %q, want %q", s, got, want.args)
		}
		if got := Command(s); got != want.command {
			t.Errorf("%q: command %q, want %q", s, got, want.command)
		}
	}
	for _, s := range []string{
		"", "-oProxyCommand=x", "web 01", "web\n01", "web;rm", "'web'", "web/01", ".web", "wéb", strings.Repeat("a", 254),
		"@web", "ana@", "-l@web", "ana@-oProxyCommand=x", "ana b@web", "ana$(id)@web", "ana@web@x", "ana:pw@web", strings.Repeat("u", 65) + "@web",
		"web:", "web:0", "web:65536", "web:022", "web:+22", "web:-1", "web:22 ", "web:22:22", "web:ssh",
		"2001:db8::1", "[2001:db8::1", "[2001:db8::1]22", "[2001:db8::1]:", "[fe80::1%en0]", "[web]", "[203.0.113.7]", "ssh://ana@web",
	} {
		_, err := ParseDestination(s)
		if err == nil {
			t.Errorf("%q accepted", s)
		} else if err != ErrDestination {
			t.Errorf("%q: %v", s, err)
		}
		if _, err := Resolve(s); err == nil {
			t.Errorf("Resolve(%q) accepted", s)
		}
		if got := Command(s); got != "ssh" {
			t.Errorf("Command(%q) = %q", s, got)
		}
	}
}
