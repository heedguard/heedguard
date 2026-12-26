// Package outdated finds the Homebrew casks and macOS apps that have a newer
// version. Casks and apps have no advisory source, so the
// engine reports what is outdated instead, as one informational finding per
// kind. It compares the inventory with Homebrew's list of casks only: it
// reads nothing and contacts no one.
package outdated

import (
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/heedguard/heedguard/internal/advisories"
)

// Package is what Find needs of an inventoried cask or app.
type Package struct {
	Ecosystem string // Homebrew-cask or macOS-app; others are ignored
	Name      string // cask token or bundle ID
	Version   string
	Path      string
	Title     string // app display name
	Kind      string // app kind: mac, ios
	Owner     string // "app-store" for an app the App Store installed
	BuildOnly bool   // the app's version is its build number
}

// Item is one outdated cask or app.
type Item struct {
	Kind      string // "cask" or "app"
	Name      string // cask token, or the app's title
	Path      string // the cask's version folder, or the app bundle
	Installed string
	Latest    string
	Token     string // the cask that brings the latest version
}

// Kinds of item, which are also the findings' checks.
const (
	Cask = "cask"
	App  = "app"
)

// Find lists what is outdated, sorted by kind and name.
//
// A cask is outdated when its installed version is older than the latest.
// A cask that updates itself (auto_updates) keeps its installed version in
// the Caskroom while the app moves on, so for those the app's own version
// counts, as `brew outdated --cask` does. An app not installed with brew
// counts when its file name belongs to exactly one cask that names its
// bundle ID, and it does not come from the App Store or Apple. An app
// without a short version string (only a build number) is not compared. When two versions cannot be compared,
// nothing is reported.
func Find(pkgs []Package, casks map[string]advisories.Cask, macOSMajor int, arch string) []Item {
	apps := map[string][]Package{} // by bundle file name
	for _, p := range pkgs {
		if p.Ecosystem == "macOS-app" && p.Kind == "mac" {
			apps[filepath.Base(p.Path)] = append(apps[filepath.Base(p.Path)], p)
		}
	}
	// Which cask each app name belongs to, when it is only one.
	owner := map[string]string{}
	shared := map[string]bool{}
	for token, c := range casks {
		for _, a := range c.Apps {
			if o, ok := owner[a]; ok && o != token {
				shared[a] = true
			}
			owner[a] = token
		}
	}

	var out []Item
	viaBrew := map[string]bool{} // app names brought by an installed cask
	for _, p := range pkgs {
		if p.Ecosystem != "Homebrew-cask" {
			continue
		}
		c, ok := casks[p.Name]
		if !ok {
			continue
		}
		for _, a := range c.Apps {
			viaBrew[a] = true
		}
		latest := c.Latest(macOSMajor, arch)
		if latest == "latest" {
			continue
		}
		installed := p.Version
		if c.AutoUpdates {
			// The app updates itself: what runs is the bundle's version.
			installed = ""
			if len(c.Apps) == 1 && len(apps[c.Apps[0]]) == 1 && !apps[c.Apps[0]][0].BuildOnly {
				installed = apps[c.Apps[0]][0].Version
			}
			latest = first(latest)
		}
		if installed == "" || installed == latest {
			continue
		}
		if cmp, ok := Compare(installed, latest); ok && cmp < 0 {
			out = append(out, Item{Kind: Cask, Name: p.Name, Path: p.Path, Installed: installed, Latest: latest, Token: p.Name})
		}
	}
	for name, ps := range apps {
		token, ok := owner[name]
		if !ok || shared[name] || viaBrew[name] || len(ps) != 1 {
			continue
		}
		p := ps[0]
		if strings.HasPrefix(p.Name, "com.apple.") || p.Owner == "app-store" || p.BuildOnly || !casks[token].Brings(p.Name) {
			continue
		}
		latest := first(casks[token].Latest(macOSMajor, arch))
		if latest == "latest" {
			continue
		}
		if cmp, ok := Compare(p.Version, latest); ok && cmp < 0 {
			title := p.Title
			if title == "" {
				title = strings.TrimSuffix(name, ".app")
			}
			out = append(out, Item{Kind: App, Name: title, Path: p.Path, Installed: p.Version, Latest: latest, Token: token})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// first is the part of a cask version before its first comma: "4.4.0" of
// "4.4.0,7123". The rest is a build or a download ID.
func first(v string) string {
	s, _, _ := strings.Cut(v, ",")
	return s
}

var plainRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,5}(-[0-9A-Za-z.]{1,32})?$`)

// Compare orders two versions made of numbers separated by dots, with an
// optional pre-release after a hyphen ("1.0.0-beta.13" comes before
// "1.0.0"). Missing parts count as 0. Anything else, or a comma-separated
// version whose builds differ, cannot be compared: ok is false.
func Compare(a, b string) (cmp int, ok bool) {
	if strings.Contains(a, ",") || strings.Contains(b, ",") {
		fa, fb := first(a), first(b)
		c, ok := Compare(fa, fb)
		if !ok || c != 0 {
			return c, ok
		}
		return 0, a == b
	}
	if !plainRe.MatchString(a) || !plainRe.MatchString(b) {
		return 0, false
	}
	na, pa, _ := strings.Cut(a, "-")
	nb, pb, _ := strings.Cut(b, "-")
	xa, xb := strings.Split(na, "."), strings.Split(nb, ".")
	for i := range max(len(xa), len(xb)) {
		ia, ib := part(xa, i), part(xb, i)
		if ia != ib {
			if ia < ib {
				return -1, true
			}
			return 1, true
		}
	}
	switch {
	case pa == pb:
		return 0, true
	case pa == "":
		return 1, true // a release comes after its pre-releases
	case pb == "":
		return -1, true
	}
	return 0, false // two pre-releases: their schemes vary
}

func part(xs []string, i int) uint64 {
	if i >= len(xs) {
		return 0
	}
	n, err := strconv.ParseUint(xs[i], 10, 64)
	if err != nil {
		return 0
	}
	return n
}
