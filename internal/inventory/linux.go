package inventory

// Linux servers read without an agent. These parsers
// take what the transport brought back (internal/remote) and run on the
// Mac. Everything in them is untrusted: a name or version that does not
// look like one goes to Rejected, and each file is capped before parsing.

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

// Distro is what /etc/os-release says, checked.
type Distro struct {
	ID        string `json:"id"`                   // debian, ubuntu, rocky, alpine…
	IDLike    string `json:"id_like,omitempty"`    // debian, "rhel centos fedora"…
	VersionID string `json:"version_id,omitempty"` // 12, 24.04, 9.4, 3.20.3
	Codename  string `json:"codename,omitempty"`
	Pretty    string `json:"pretty,omitempty"`
}

// kernelRe is a plausible uname -r; anything else is dropped.
var kernelRe = regexp.MustCompile(`^[0-9][A-Za-z0-9._+~-]{0,127}$`)

// Family is the package format of a distro: dpkg, rpm, apk, or "".
func (d Distro) Family() string {
	for _, id := range append([]string{d.ID}, strings.Fields(d.IDLike)...) {
		switch id {
		case "debian", "ubuntu":
			return "dpkg"
		case "rhel", "fedora", "centos", "rocky", "almalinux", "suse", "opensuse", "amzn":
			return "rpm"
		case "alpine":
			return "apk"
		}
	}
	return ""
}

// MaxPackageDB caps each package database before parsing. A full desktop
// Debian has ~3 MB of dpkg status; 32 MiB leaves room without letting a
// server exhaust memory.
const MaxPackageDB = 32 << 20

var (
	osIDRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	osVerRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]{0,63}$`)
	linuxNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,199}$`)
	linuxVerRe  = regexp.MustCompile(`^([0-9]{1,10}:)?[A-Za-z0-9][A-Za-z0-9.+~^_-]{0,199}$`)
)

// ParseOSRelease reads /etc/os-release. Values may be quoted; anything that
// does not match its format is dropped.
func ParseOSRelease(b []byte) (Distro, error) {
	if len(b) > 64<<10 {
		return Distro{}, fmt.Errorf("os-release: %d bytes", len(b))
	}
	var d Distro
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			if osIDRe.MatchString(v) {
				d.ID = v
			}
		case "ID_LIKE":
			var like []string
			for _, f := range strings.Fields(v) {
				if osIDRe.MatchString(f) {
					like = append(like, f)
				}
			}
			d.IDLike = strings.Join(like, " ")
		case "VERSION_ID":
			if osVerRe.MatchString(v) {
				d.VersionID = v
			}
		case "VERSION_CODENAME":
			if osIDRe.MatchString(v) {
				d.Codename = v
			}
		case "PRETTY_NAME":
			if !strings.ContainsFunc(v, func(c rune) bool {
				return c < 0x20 || c == 0x7f || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069)
			}) && len(v) <= 128 {
				d.Pretty = v
			}
		}
	}
	if d.ID == "" {
		return Distro{}, fmt.Errorf("os-release: no valid ID")
	}
	return d, nil
}

// linuxPackage checks one entry and adds it, or its rejection.
func (r *Result) linuxPackage(eco, loc, name, version, origin, originVersion string) {
	switch {
	case !linuxNameRe.MatchString(name):
		r.reject(eco, loc, fmt.Sprintf("invalid package name %q", trunc(name)))
	case !linuxVerRe.MatchString(version):
		r.reject(eco, loc, fmt.Sprintf("invalid version %q for %s", trunc(version), name))
	default:
		p := Package{Ecosystem: eco, Name: name, Version: version, Source: eco, Location: loc}
		if origin != "" && linuxNameRe.MatchString(origin) {
			p.Origin = origin
			if originVersion != "" && linuxVerRe.MatchString(originVersion) {
				p.OriginVersion = originVersion
			}
		}
		r.Packages = append(r.Packages, p)
	}
}

func trunc(s string) string {
	if len(s) > 64 {
		s = s[:64] + "…"
	}
	return strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return '?'
		}
		return c
	}, s)
}

// DpkgStatus is where Debian and Ubuntu keep the installed packages.
const DpkgStatus = "/var/lib/dpkg/status"

// ParseDpkgStatus reads /var/lib/dpkg/status: paragraphs of fields, of
// which only packages whose Status is "install ok installed" count. The
// source package, when it differs, is in "Source: name (version)".
func ParseDpkgStatus(b []byte, r *Result) {
	if len(b) > MaxPackageDB {
		r.reject("dpkg", DpkgStatus, "larger than 32 MiB")
		return
	}
	for _, para := range bytes.Split(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")), []byte("\n\n")) {
		f := map[string]string{}
		for _, line := range strings.Split(string(para), "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue // continuation lines: descriptions, conffiles
			}
			k, v, ok := strings.Cut(line, ":")
			if ok {
				f[k] = strings.TrimSpace(v)
			}
		}
		if f["Package"] == "" && f["Status"] == "" {
			continue
		}
		if f["Status"] != "install ok installed" {
			continue
		}
		origin, originVer := f["Source"], ""
		if n, v, ok := strings.Cut(origin, " ("); ok {
			origin, originVer = n, strings.TrimSuffix(v, ")")
		}
		if origin == "" {
			origin = f["Package"]
		}
		if originVer == "" {
			originVer = f["Version"]
		}
		r.linuxPackage("dpkg", DpkgStatus, f["Package"], f["Version"], origin, originVer)
	}
}

// RPMQueryFormat is the fixed format of `rpm -qa` that ParseRPM reads.
const RPMQueryFormat = `%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\n`

// ParseRPM reads `rpm -qa --qf RPMQueryFormat`. The version is
// [epoch:]version-release, as rpm compares it; the source package comes
// from the name of the source RPM.
func ParseRPM(b []byte, r *Result) {
	if len(b) > MaxPackageDB {
		r.reject("rpm", "rpm", "larger than 32 MiB")
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) == 1 && f[0] == "" {
			continue
		}
		if len(f) != 6 {
			r.reject("rpm", "rpm", fmt.Sprintf("line with %d fields", len(f)))
			continue
		}
		if f[0] == "gpg-pubkey" {
			continue // imported signing keys, not software
		}
		ver := f[2] + "-" + f[3]
		if f[1] != "0" && f[1] != "" {
			ver = f[1] + ":" + ver
		}
		origin, originVer := srpm(f[5])
		r.linuxPackage("rpm", "rpm", f[0], ver, origin, originVer)
	}
	if sc.Err() != nil {
		r.reject("rpm", "rpm", "line longer than 64 KiB")
	}
}

// srpm splits "openssl-3.0.7-27.el9.src.rpm" into name and version-release.
func srpm(s string) (string, string) {
	s = strings.TrimSuffix(s, ".src.rpm")
	s = strings.TrimSuffix(s, ".nosrc.rpm")
	i := strings.LastIndexByte(s, '-')
	if i <= 0 {
		return "", ""
	}
	j := strings.LastIndexByte(s[:i], '-')
	if j <= 0 {
		return "", ""
	}
	return s[:j], s[j+1:]
}

// ApkInstalled is Alpine's database of installed packages.
const ApkInstalled = "/lib/apk/db/installed"

// ParseApk reads /lib/apk/db/installed: paragraphs of one-letter fields;
// P is the name, V the version and o the origin (source) package.
func ParseApk(b []byte, r *Result) {
	if len(b) > MaxPackageDB {
		r.reject("apk", ApkInstalled, "larger than 32 MiB")
		return
	}
	for _, para := range bytes.Split(b, []byte("\n\n")) {
		var name, ver, origin string
		for _, line := range strings.Split(string(para), "\n") {
			switch {
			case strings.HasPrefix(line, "P:"):
				name = line[2:]
			case strings.HasPrefix(line, "V:"):
				ver = line[2:]
			case strings.HasPrefix(line, "o:"):
				origin = line[2:]
			}
		}
		if name == "" && ver == "" {
			continue
		}
		r.linuxPackage("apk", ApkInstalled, name, ver, origin, ver)
	}
}

// Server builds a server's inventory from the transport's sections: the
// distro from os-release, then the package database of its family. What
// could not be read is an error, never an empty inventory that would look
// like a server with nothing installed.
func Server(sections map[string][]byte) (*Result, *Distro) {
	r := &Result{}
	d, err := ParseOSRelease(sections["os-release"])
	if err != nil {
		r.errorf(err)
		return r, nil
	}
	family := d.Family()
	if family == "" {
		// Unknown distro: try every format; what is found still counts,
		// and the match marks it not verifiable.
		for _, f := range []string{"dpkg", "rpm", "apk"} {
			if len(sections[f]) > 0 {
				family = f
				break
			}
		}
	}
	b := sections[family]
	if family == "" || len(b) == 0 {
		r.errorf(fmt.Errorf("%s: no package database could be read", d.ID))
		return r, &d
	}
	switch family {
	case "dpkg":
		r.Roots = append(r.Roots, Root{Source: "dpkg", Path: DpkgStatus})
		ParseDpkgStatus(b, r)
	case "rpm":
		r.Roots = append(r.Roots, Root{Source: "rpm", Path: "rpm -qa"})
		ParseRPM(b, r)
	case "apk":
		r.Roots = append(r.Roots, Root{Source: "apk", Path: ApkInstalled})
		ParseApk(b, r)
	}
	if len(r.Packages) == 0 {
		r.errorf(fmt.Errorf("%s: the package database lists no packages", d.ID))
	}
	if k := strings.TrimSpace(string(sections["uname"])); kernelRe.MatchString(k) {
		r.Kernel = k
	}
	installed := map[string]bool{}
	for _, p := range r.Packages {
		installed[p.Name] = true
	}
	r.Exposure = ParseExposure(sections, installed)
	r.Posture = ServerPosture(sections, d, installed)
	return r, &d
}
