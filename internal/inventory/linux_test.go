package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixtures come from official images pinned by digest (the IMAGE file
// next to each): Debian 12, Ubuntu 24.04, Rocky Linux 9 and Alpine 3.20.
func linuxFixture(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	s := map[string][]byte{}
	for file, section := range map[string]string{"os-release": "os-release", "dpkg-status": "dpkg", "rpm-packages": "rpm", "apk-installed": "apk"} {
		if b, err := os.ReadFile(filepath.Join("testdata/linux", dir, file)); err == nil {
			s[section] = b
		}
	}
	return s
}

func TestServerInventory(t *testing.T) {
	type pkg struct{ name, version, origin, originVersion string }
	cases := []struct {
		dir, id, version, eco string
		count                 int
		want                  []pkg
	}{
		{"debian-12", "debian", "12", "dpkg", 88, []pkg{
			{"bash", "5.2.15-2+b13", "bash", "5.2.15-2"},
			{"libsystemd0", "252.39-1~deb12u2", "systemd", "252.39-1~deb12u2"},
		}},
		{"ubuntu-24.04", "ubuntu", "24.04", "dpkg", 92, []pkg{
			{"libc6", "2.39-0ubuntu8.12", "glibc", "2.39-0ubuntu8.12"},
		}},
		{"rockylinux-9", "rocky", "9.9", "rpm", 146, []pkg{ // 147 lines, one gpg-pubkey
			{"openssl", "1:3.5.9-1.el9_9", "openssl", "3.5.9-1.el9_9"},
			{"glibc", "2.34-290.el9_9", "glibc", "2.34-290.el9_9"},
		}},
		{"alpine-3.20", "alpine", "3.20.10", "apk", 14, []pkg{
			{"musl", "1.2.5-r3", "musl", "1.2.5-r3"},
		}},
	}
	for _, c := range cases {
		t.Run(c.dir, func(t *testing.T) {
			r, d := Server(linuxFixture(t, c.dir))
			if d == nil || d.ID != c.id || !strings.HasPrefix(d.VersionID, c.version[:min(len(c.version), len(d.VersionID))]) || d.Family() != c.eco {
				t.Fatalf("distro: %+v", d)
			}
			if len(r.Errors) > 0 || len(r.Rejected) > 0 {
				t.Errorf("errors %v, rejected %v", r.Errors, r.Rejected)
			}
			if len(r.Packages) != c.count {
				t.Errorf("%d packages, want %d", len(r.Packages), c.count)
			}
			byName := map[string]Package{}
			for _, p := range r.Packages {
				if p.Ecosystem != c.eco {
					t.Fatalf("ecosystem %q", p.Ecosystem)
				}
				byName[p.Name] = p
			}
			for _, w := range c.want {
				p, ok := byName[w.name]
				if !ok || p.Version != w.version || p.Origin != w.origin || p.OriginVersion != w.originVersion {
					t.Errorf("%s: %+v, want %+v", w.name, p, w)
				}
			}
		})
	}
}

func TestServerInventoryHostile(t *testing.T) {
	deb := []byte("ID=debian\nVERSION_ID=12\n")
	r, _ := Server(map[string][]byte{"os-release": deb, "dpkg": []byte(
		"Package: good\nStatus: install ok installed\nVersion: 1.0-1\n\n" +
			"Package: removed\nStatus: deinstall ok config-files\nVersion: 1.0\n\n" +
			"Package: ../../etc\nStatus: install ok installed\nVersion: 1\n\n" +
			"Package: bidi‮\nStatus: install ok installed\nVersion: 1\n\n" +
			"Package: badver\nStatus: install ok installed\nVersion: $(id)\n\n" +
			"Package: longsource\nStatus: install ok installed\nVersion: 2\nSource: x; rm (9)\n\n" +
			"\x00\x01\x02 binary garbage\n\n")})
	if len(r.Packages) != 2 || r.Packages[0].Name != "good" || r.Packages[1].Origin != "" || len(r.Rejected) != 3 {
		t.Errorf("packages %+v\nrejected %+v", r.Packages, r.Rejected)
	}

	// The running kernel is kept only when it looks like one.
	for k, want := range map[string]string{"6.8.0-35-generic\n": "6.8.0-35-generic", "$(reboot)": "", "": "", "6.8.0 generic": ""} {
		r, _ := Server(map[string][]byte{"os-release": deb, "uname": []byte(k), "dpkg": []byte("Package: good\nStatus: install ok installed\nVersion: 1.0-1\n")})
		if r.Kernel != want {
			t.Errorf("uname %q: kernel %q, want %q", k, r.Kernel, want)
		}
	}

	// Too big: rejected, not parsed; and an empty database is an error,
	// never a server with nothing installed.
	r, _ = Server(map[string][]byte{"os-release": deb, "dpkg": make([]byte, MaxPackageDB+1)})
	if len(r.Packages) != 0 || len(r.Rejected) != 1 || len(r.Errors) != 1 {
		t.Errorf("huge: %+v", r)
	}
	r, _ = Server(map[string][]byte{"os-release": deb})
	if len(r.Errors) != 1 {
		t.Errorf("no database: %+v", r.Errors)
	}
	if r, d := Server(map[string][]byte{"os-release": []byte("ID=\"$(reboot)\"\n")}); d != nil || len(r.Errors) != 1 {
		t.Errorf("bad os-release: %+v %+v", d, r)
	}

	// rpm: wrong field counts and odd versions are rejected one by one.
	r = &Result{}
	ParseRPM([]byte("a\t0\t1\t1\tx86_64\ta-1-1.src.rpm\nshort\t0\n"+strings.Repeat("x", 70<<10)+"\n"), r)
	if len(r.Packages) != 1 || len(r.Rejected) != 2 {
		t.Errorf("rpm: %+v %+v", r.Packages, r.Rejected)
	}

	// An unknown distro still gets its packages read.
	r, d := Server(map[string][]byte{"os-release": []byte("ID=nixlike\n"), "apk": []byte("P:musl\nV:1.2.5-r3\no:musl\n")})
	if d == nil || d.Family() != "" || len(r.Packages) != 1 {
		t.Errorf("unknown distro: %+v %+v", d, r)
	}
}

func TestSRPM(t *testing.T) {
	for in, want := range map[string]string{
		"openssl-3.0.7-27.el9.src.rpm":        "openssl 3.0.7-27.el9",
		"python3.11-pip-22.3.1-4.el9.src.rpm": "python3.11-pip 22.3.1-4.el9",
		"(none)":                              " ",
		"x-1.nosrc.rpm":                       " ",
	} {
		n, v := srpm(in)
		if n+" "+v != want {
			t.Errorf("%s: %q %q", in, n, v)
		}
	}
}
