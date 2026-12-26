package inventory

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
)

// System is macOS itself, read from SystemVersion.plist. Its
// advisories come from SOFA's feed; Safari is a macOS-app checked as SOFA's
// Safari.
type System struct{}

func (System) Name() string { return "macos" }

// macVerRe is a macOS release: 27.2.1, 15.8.
var macVerRe = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){1,2}$`)

func (s System) Collect(env Env, r *Result) {
	if env.SystemVersion == "" {
		return
	}
	info, err := readPlistStrings(env.SystemVersion)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		r.reject(s.Name(), env.SystemVersion, "no readable SystemVersion.plist")
		return
	}
	v := info["ProductVersion"]
	if info["ProductName"] != "macOS" && info["ProductName"] != "Mac OS X" || !macVerRe.MatchString(v) {
		r.reject(s.Name(), env.SystemVersion, fmt.Sprintf("bad macOS version %q", v))
		return
	}
	r.Packages = append(r.Packages, Package{Ecosystem: "macOS", Name: "macOS", Version: v, Source: s.Name(),
		Location: env.SystemVersion, Direct: boolp(true)})
}
