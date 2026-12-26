package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Apps lists .app bundles in the app folders without walking into them.
//
// osv-scalibr walks into every bundle: on a developer's Mac it took 50 s and
// reported 14 apps that are not installed apps (.dSYM folders, SDK apps
// inside Xcode, helper apps inside other bundles). Here a bundle is a
// leaf: its Info.plist is read and nothing below it is visited. Plain
// folders (Utilities, a vendor's folder) are entered up to appMaxDepth.
//
// iOS apps installed on Apple silicon are a wrapper bundle whose real app,
// with its own Info.plist, sits in Wrapper/<name>.app. A symlinked bundle
// (Safari in /Applications points into /System/Cryptexes) is followed only
// if it resolves inside one of env.LinkRoots or the app folder itself.
type Apps struct{}

const appMaxDepth = 3

func (Apps) Name() string { return "macos-app" }

func (a Apps) Collect(env Env, r *Result) {
	for _, dir := range env.AppDirs {
		if !isDir(dir) {
			continue
		}
		r.Roots = append(r.Roots, Root{Source: a.Name(), Path: dir})
		a.walk(env, dir, dir, 1, r)
	}
}

func (a Apps) walk(env Env, appDir, dir string, depth int, r *Result) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		r.errorf(err)
		return
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		isApp := strings.HasSuffix(e.Name(), ".app")
		switch {
		case isApp && e.Type()&os.ModeSymlink != 0:
			real := ""
			for _, root := range append([]string{appDir}, env.LinkRoots...) {
				if rp, err := ResolveWithin(root, p); err == nil {
					real = rp
					break
				}
			}
			if real == "" || !isDir(real) {
				r.reject(a.Name(), p, "app link points outside the allowed folders")
				continue
			}
			a.app(p, real, r)
		case isApp && e.IsDir():
			a.app(p, p, r)
		case e.IsDir() && depth < appMaxDepth && !strings.HasSuffix(e.Name(), ".dSYM") && !strings.HasPrefix(e.Name(), "."):
			a.walk(env, appDir, p, depth+1, r)
		}
	}
}

// app reads one bundle. loc is where it is listed, real where its files are.
func (a Apps) app(loc, real string, r *Result) {
	if why := CheckPath(loc); why != "" {
		r.reject(a.Name(), loc, why)
		return
	}
	kind := "mac"
	info, err := readPlistStrings(filepath.Join(real, "Contents", "Info.plist"))
	if err != nil {
		inner, _ := filepath.Glob(filepath.Join(real, "Wrapper", "*.app", "Info.plist"))
		if len(inner) != 1 {
			r.reject(a.Name(), loc, "no readable Info.plist")
			return
		}
		if info, err = readPlistStrings(inner[0]); err != nil {
			r.reject(a.Name(), loc, "no readable Info.plist")
			return
		}
		kind = "ios"
	}
	id := info["CFBundleIdentifier"]
	ver := info["CFBundleShortVersionString"]
	buildOnly := strings.TrimSpace(ver) == ""
	if buildOnly {
		ver = info["CFBundleVersion"]
	}
	ver = strings.TrimSpace(ver)
	if !bundleIDRe.MatchString(id) {
		r.reject(a.Name(), loc, fmt.Sprintf("bad bundle identifier %q", id))
		return
	}
	if !appVerRe.MatchString(ver) {
		r.reject(a.Name(), loc, fmt.Sprintf("bad version %q", ver))
		return
	}
	title := info["CFBundleDisplayName"]
	if title == "" {
		title = info["CFBundleName"]
	}
	if title == "" || len(title) > 128 || CheckPath(title) != "" {
		title = strings.TrimSuffix(filepath.Base(loc), ".app")
	}
	p := Package{Ecosystem: "macOS-app", Name: id, Version: ver, Source: a.Name(), Location: loc, Title: title, Kind: kind, BuildOnly: buildOnly}
	// The App Store updates what it installed.
	if _, err := os.Stat(filepath.Join(real, "Contents", "_MASReceipt", "receipt")); err == nil {
		p.Owner = "app-store"
	}
	r.Packages = append(r.Packages, p)
}
