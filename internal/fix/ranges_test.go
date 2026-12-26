package fix

import "testing"

func TestFitsNPM(t *testing.T) {
	for _, c := range []struct {
		rng, v string
		want   bool
	}{
		{"^1.2.3", "1.2.3", true}, {"^1.2.3", "1.9.0", true}, {"^1.2.3", "2.0.0", false}, {"^1.2.3", "1.2.2", false},
		{"^0.2.3", "0.2.9", true}, {"^0.2.3", "0.3.0", false}, {"^0.0.3", "0.0.3", true}, {"^0.0.3", "0.0.4", false},
		{"^1.2.x", "1.9.9", true}, {"^0.x", "0.9.0", true}, {"^0.x", "1.0.0", false}, {"^0.0", "0.0.9", true}, {"^0.0", "0.1.0", false},
		{"~1.2.3", "1.2.9", true}, {"~1.2.3", "1.3.0", false}, {"~1.2", "1.2.0", true}, {"~1", "1.9.0", true}, {"~1", "2.0.0", false},
		{"~0.2.3", "0.2.4", true}, {"~> 1.2", "1.2.5", true},
		{"1.2.3", "1.2.3", true}, {"=1.2.3", "1.2.4", false}, {"v1.2.3", "1.2.3", true},
		{"1.x", "1.5.0", true}, {"1.x", "2.0.0", false}, {"1.2.*", "1.2.7", true}, {"1", "1.4.0", true}, {"*", "9.9.9", true}, {"", "0.0.1", true}, {"x", "3.0.0", true},
		{">=1.2.3", "1.2.3", true}, {">1.2.3", "1.2.3", false}, {"<1.2.3", "1.2.2", true}, {"<=1.2.3", "1.2.3", true},
		{">1.2", "1.2.9", false}, {">1.2", "1.3.0", true}, {"<1.2", "1.1.9", true}, {"<1.2", "1.2.0", false}, {"<=1.2", "1.2.9", true}, {"<=1.2", "1.3.0", false},
		{">= 1.2.3 < 2", "1.5.0", true}, {">=1.2.3 <2", "2.0.0", false},
		{"1.2.3 - 2.3.4", "2.3.4", true}, {"1.2.3 - 2.3.4", "2.3.5", false}, {"1.2 - 2.3", "2.3.9", true}, {"1.2 - 2.3", "2.4.0", false}, {"1.2.3 - 2", "2.9.9", true},
		{"^1.0.0 || ^2.0.0", "2.1.0", true}, {"<1.0.0 || >=3.0.0", "2.0.0", false},
		{"npm:other@^1.2.0", "1.3.0", true},
		// Prereleases only within a set naming the same tuple.
		{"^1.2.3", "1.3.0-beta.1", false}, {"^1.2.3-beta.1", "1.2.3-beta.2", true}, {"^1.2.3-beta.1", "1.2.4-beta.1", false}, {">=1.0.0-0", "1.0.0-rc.1", true},
	} {
		got, err := Fits("npm", c.rng, c.v)
		if err != nil || got != c.want {
			t.Errorf("%q %s = %v, %v; want %v", c.rng, c.v, got, err, c.want)
		}
	}
	for _, rng := range []string{"latest", "next", "git+https://x/y.git", "file:../a", "workspace:*", "github:a/b", "https://x/y.tgz", ">=a.b", "^1.2.3; rm", "link:../a"} {
		if ok, err := Fits("npm", rng, "1.0.0"); err == nil {
			t.Errorf("%q evaluated: %v", rng, ok)
		}
	}
}

func TestFitsPyPI(t *testing.T) {
	for _, c := range []struct {
		rng, v string
		want   bool
	}{
		{">=1.21.1,<3", "2.0.7", true}, {">=1.21.1,<3", "3.0.0", false}, {">=1.21.1, <1.27", "1.26.18", true}, {">=1.21.1,<1.27", "1.27.0", false},
		{"==2.0.*", "2.0.7", true}, {"==2.0.*", "2.1.0", false}, {"!=2.0.*", "2.1.0", true}, {"!=1.26.0", "1.26.0", false},
		{"~=1.26", "1.30.0", true}, {"~=1.26", "2.0.0", false}, {"~=1.26.5", "1.26.9", true}, {"~=1.26.5", "1.27.0", false},
		{"^1.26", "1.99.0", true}, {"^1.26", "2.0.0", false}, {"^0.4.1", "0.4.9", true}, {"^0.4.1", "0.5.0", false},
		{"~1.26.3", "1.26.9", true}, {"~1.26.3", "1.27.0", false}, {"~1", "1.9", true}, {"~1", "2.0", false},
		{"1.26.5", "1.26.5", true}, {"*", "9.0", true}, {">=2.0 || <1.0", "0.5", true}, {">=2.0 || <1.0", "1.5", false},
		{">=1.0", "2.0rc1", false}, // prereleases never fit
	} {
		got, err := Fits("PyPI", c.rng, c.v)
		if err != nil || got != c.want {
			t.Errorf("%q %s = %v, %v; want %v", c.rng, c.v, got, err, c.want)
		}
	}
	for _, rng := range []string{"latest", ">=1.0; python_version<'3'", "@ https://x", "~=1", ">=*", ">=1.0 rm"} {
		if ok, err := Fits("PyPI", rng, "1.0"); err == nil {
			t.Errorf("%q evaluated: %v", rng, ok)
		}
	}
}

func TestFitsRubyGems(t *testing.T) {
	for _, c := range []struct {
		rng, v string
		want   bool
	}{
		{">= 0", "0.0.1", true}, {"= 2.2.8", "2.2.8", true}, {"2.2.8", "2.2.8.1", false}, {"!= 2.2.8", "2.2.8.1", true},
		{"~> 2.2", "2.9.0", true}, {"~> 2.2", "3.0.0", false}, {"~> 2.2.4", "2.2.9", true}, {"~> 2.2.4", "2.3.0", false}, {"~> 2", "2.9", true}, {"~> 2", "3.0", false},
		{">= 2.2.4, < 3", "2.2.8.1", true}, {">= 2.2.4, < 3", "3.0.0", false}, {"> 1.0, <= 1.5", "1.5", true}, {"< 1.0", "1.0.0", false},
		{"~> 1.0.0.rc1", "1.0.5", true},
		// A prerelease never fits: bundler does not pick one unless asked.
		{">= 0", "3.0.0.beta1", false},
	} {
		got, err := Fits("RubyGems", c.rng, c.v)
		if err != nil || got != c.want {
			t.Errorf("%q %s = %v, %v; want %v", c.rng, c.v, got, err, c.want)
		}
	}
	for _, rng := range []string{"", ">= a", "~>", ">= 1.0; id", "=~ 1.0", ">= 1.0 || < 2"} {
		if ok, err := Fits("RubyGems", rng, "1.0.0"); err == nil {
			t.Errorf("%q evaluated: %v", rng, ok)
		}
	}
}
