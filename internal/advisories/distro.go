package advisories

// Advisories of Linux distributions, one copy per release.
// OSV publishes them per distribution ("Debian") with each
// affected entry naming its release ("Debian:13"). A release's copy comes
// from the distribution's dump and change index, keeping only the records
// that affect the release. OSV also serves per-release dumps
// ("Debian:13/all.zip"), but they are leftovers of an older format whose
// newest record is from 2024 (checked 2026-12-12): never used.

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

// distros are the distributions with advisories in OSV that HeedGuard
// reads. Ubuntu comes from Canonical's OVAL.
var distros = map[string]*regexp.Regexp{
	"Debian":      regexp.MustCompile(`^Debian:[0-9]{1,2}$`),
	"Alpine":      regexp.MustCompile(`^Alpine:v[0-9]{1,2}\.[0-9]{1,2}$`),
	"Rocky Linux": regexp.MustCompile(`^Rocky Linux:[0-9]{1,2}$`),
	"AlmaLinux":   regexp.MustCompile(`^AlmaLinux:[0-9]{1,2}$`),
}

// DistroRelease says whether eco is a release ecosystem HeedGuard reads,
// and its distribution.
func DistroRelease(eco string) (string, bool) {
	base, _, ok := strings.Cut(eco, ":")
	if !ok {
		return "", false
	}
	re, known := distros[base]
	if !known || !re.MatchString(eco) {
		return "", false
	}
	return base, true
}

var majorRe = regexp.MustCompile(`^[0-9]{1,2}`)

// DistroEcosystem maps what /etc/os-release says (ID, VERSION_ID and
// VERSION_CODENAME) to the release ecosystem
// its packages are matched in, or "" when HeedGuard has no source for it.
// Raspbian rebuilds Debian, and its +rpi versions sort after Debian's,
// so it is matched as the Debian of its version.
func DistroEcosystem(id, versionID, codename string) string {
	if id == "ubuntu" {
		eco := "Ubuntu:" + codename
		if _, ok := UbuntuRelease(eco); ok {
			return eco
		}
		return ""
	}
	major := majorRe.FindString(versionID)
	var eco string
	switch id {
	case "debian", "raspbian":
		eco = "Debian:" + major
	case "rocky":
		eco = "Rocky Linux:" + major
	case "almalinux":
		eco = "AlmaLinux:" + major
	case "alpine":
		parts := strings.SplitN(versionID, ".", 3)
		if len(parts) >= 2 {
			eco = "Alpine:v" + parts[0] + "." + parts[1]
		}
	}
	if _, ok := DistroRelease(eco); !ok {
		return ""
	}
	return eco
}

// OnlyFixed says whether the source of a release lists only the advisories
// that already have a fix: not having an advisory does not say that the
// release is not affected. Debian's lists the pending ones too, and the
// others have them in a copy of their own, unless there is none for
// the release (Rocky Linux 10) or it is empty (an old Alpine).
func (d *DB) OnlyFixed(eco string) bool {
	if base, ok := DistroRelease(eco); !ok || base == "Debian" {
		if _, ubuntu := UbuntuRelease(eco); !ubuntu {
			return false
		}
	}
	from, ok := PendingEcosystem(eco)
	if !ok {
		return true
	}
	m, err := readMeta(filepath.Join(d.dir, ecoDir(from)))
	return err != nil || m.Records == 0
}

// ecoDir is the folder of an ecosystem's copy: release names hold ':' and
// spaces, which stay out of paths.
func ecoDir(eco string) string {
	_, ubuntu := UbuntuRelease(eco)
	if _, ok := DistroRelease(eco); ok || ubuntu || isPending(eco) {
		return strings.NewReplacer(":", "_", " ", "_").Replace(eco)
	}
	return eco
}

// osvSegment is the URL segment of the dump, the change index and single
// records: the distribution's, for a release.
func osvSegment(eco string) string {
	if base, ok := DistroRelease(eco); ok {
		return url.PathEscape(base)
	}
	return eco
}

// maxDistroFetch is how many changed records an incremental update of a
// release fetches one by one; more, and the dump costs less (OSV rewrote
// all 60,337 Debian records on 2026-12-05).
const maxDistroFetch = 3000
