package outdated

import (
	"fmt"
	"strings"
	"testing"

	"github.com/heedguard/heedguard/internal/advisories"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"1.7.6", "1.7.20", -1, true},
		{"14742923", "15859902", -1, true},
		{"2024.0312", "2026.0324", -1, true},
		{"4.8", "4.7.2", 1, true},
		{"1.0", "1.0.0", 0, true},
		{"1.0.0-beta.13", "1.3.0", -1, true},
		{"1.0.0-beta.13", "1.0.0", -1, true},
		{"1.0.0", "1.0.0-rc1", 1, true},
		{"1.0.0-a", "1.0.0-b", 0, false},
		{"4.4.0,7123", "4.4.0,7200", 0, false},
		{"4.3.3,7123", "4.4.0,7200", -1, true},
		{"90c60853d", "19161", 0, false},
		{"latest", "1.0", 0, false},
		{"1.0 beta", "1.0", 0, false},
	} {
		cmp, ok := Compare(c.a, c.b)
		if cmp != c.cmp || ok != c.ok {
			t.Errorf("%s vs %s: %d %v, want %d %v", c.a, c.b, cmp, ok, c.cmp, c.ok)
		}
	}
}

func TestFind(t *testing.T) {
	casks := map[string]advisories.Cask{
		"kid3":   {Version: "3.10.2", Apps: []string{"kid3.app"}},
		"same":   {Version: "1.0"},
		"auto":   {Version: "2.0,99", AutoUpdates: true, Apps: []string{"Auto.app"}},
		"latest": {Version: "latest", Apps: []string{"L.app"}},
		"chrome": {Version: "159.0", AutoUpdates: true, Apps: []string{"Google Chrome.app"}, IDs: []string{"com.google.chrome", "com.google.chrome.plist"}},
		"pencil": {Version: "3.1.1", Apps: []string{"Pencil.app"}, IDs: []string{"com.evolus.pencil"}},
		"twin1":  {Version: "9.0", Apps: []string{"Twin.app"}, IDs: []string{"a.twin"}},
		"twin2":  {Version: "9.0", Apps: []string{"Twin.app"}, IDs: []string{"a.twin"}},
		"mas":    {Version: "9.0", Apps: []string{"Mas.app"}, IDs: []string{"a.mas"}},
		"build":  {Version: "9.0", Apps: []string{"Build.app"}, IDs: []string{"a.build"}},
		"apple":  {Version: "99.0", Apps: []string{"Pages.app"}, IDs: []string{"com.apple.iwork.pages"}},
	}
	cask := func(t, v string) Package {
		return Package{Ecosystem: "Homebrew-cask", Name: t, Version: v, Path: "/opt/homebrew/Caskroom/" + t + "/" + v}
	}
	app := func(file, id, v string) Package {
		return Package{Ecosystem: "macOS-app", Name: id, Version: v, Path: "/Applications/" + file, Kind: "mac"}
	}
	mas := app("Mas.app", "a.mas", "1.0")
	mas.Owner = "app-store"
	build := app("Build.app", "a.build", "1.0")
	build.BuildOnly = true
	pkgs := []Package{
		cask("kid3", "3.9.7"), app("kid3.app", "org.kde.kid3", "3.9.7"), // the cask's app: once
		cask("same", "1.0"),
		cask("auto", "1.0,50"), app("Auto.app", "a.auto", "1.5"), // its app's version counts
		cask("latest", "1.0"),
		cask("gone", "1.0"), // not in the list
		app("Google Chrome.app", "com.google.Chrome", "158.0.1"),
		app("Pencil.app", "dev.pencil.desktop", "1.1.7"),
		app("Twin.app", "a.twin", "1.0"),
		mas, build,
		app("Pages.app", "com.apple.iWork.Pages", "14.0"),
	}
	var got []string
	for _, it := range Find(pkgs, casks, 27, "arm64") {
		got = append(got, fmt.Sprintf("%s %s %s→%s %s", it.Kind, it.Name, it.Installed, it.Latest, it.Token))
	}
	want := []string{"app Google Chrome 158.0.1→159.0 chrome", "cask auto 1.5→2.0 auto", "cask kid3 3.9.7→3.10.2 kid3"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
