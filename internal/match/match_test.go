package match

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/advisories"
	"github.com/heedguard/heedguard/internal/contract"
)

var t0 = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

type fakeSource map[string][]*advisories.Record // per ecosystem

func (f fakeSource) Lookup(eco, name string) ([]*advisories.Record, error) {
	recs, ok := f[eco]
	if !ok {
		if slices.Contains(advisories.Ecosystems, eco) {
			return nil, advisories.ErrNotDownloaded
		}
		return nil, errUnknown
	}
	var out []*advisories.Record
	for _, r := range recs {
		if slices.Contains(packagesOf(r, eco), advisories.Normalize(eco, name)) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f fakeSource) Get(eco, id string) (*advisories.Record, error) {
	for _, r := range f[eco] {
		if r.ID == id {
			return r, nil
		}
	}
	return nil, nil
}

var errUnknown = &unknownErr{}

type unknownErr struct{}

func (*unknownErr) Error() string { return "unknown ecosystem" }

func rec(id, eco, pkg string, aliases []string, r advisories.Range) *advisories.Record {
	return &advisories.Record{ID: id, Aliases: aliases, Affected: []advisories.Affected{
		{Package: advisories.Package{Ecosystem: eco, Name: pkg}, Ranges: []advisories.Range{r}}}}
}

func pkg(eco, name, version, loc string) Package {
	return Package{Ecosystem: eco, Name: name, Version: version, Location: loc, Relation: "direct", Scope: "production"}
}

func strs(ms []Match) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.String())
	}
	return out
}

func TestRun(t *testing.T) {
	withdrawnAt := t0
	gone := rec("GHSA-gone", "npm", "lodash", []string{"CVE-2020-9"}, rng(intro("0")))
	gone.Withdrawn = &withdrawnAt
	src := fakeSource{
		"npm": {
			rec("GHSA-aaaa", "npm", "lodash", []string{"CVE-2021-1"}, rng(intro("0"), fixed("4.17.21"))),
			rec("GHSA-bbbb", "npm", "lodash", nil, rng(intro("4.0.0"), fixed("4.17.12"))),
			rec("MAL-2026-1", "npm", "evil", nil, rng(intro("0"))),
			rec("GHSA-cccc", "npm", "left-pad", nil, rng(intro("0"), fixed("1.0.0"))),
			rec("GHSA-dddd", "npm", "not-installed", nil, rng(intro("0"))),
			gone,
		},
		"PyPI": {
			// Same CVE from two databases: one finding.
			rec("GHSA-pppp", "PyPI", "Django", []string{"CVE-2023-5"}, rng(intro("4.0"), fixed("4.2.2"))),
			rec("PYSEC-2023-1", "PyPI", "django", []string{"CVE-2023-5"}, rng(intro("4.0"), fixed("4.2.2"))),
		},
	}
	in := Input{Now: t0, Packages: []Package{
		pkg("npm", "lodash", "4.17.11", "/p/a/package-lock.json"),
		pkg("npm", "lodash", "4.17.20", "/p/b/package-lock.json"),
		pkg("npm", "lodash", "4.17.21", "/p/c/package-lock.json"),
		pkg("npm", "evil", "1.0.0", "/p/a/package-lock.json"),
		pkg("npm", "left-pad", "1.3.0", "/p/a/package-lock.json"),
		pkg("PyPI", "Django", "4.2.1", "/p/py/poetry.lock"),
		pkg("PyPI", "django", "4.2.1", "/p/py2/uv.lock"),
		pkg("PyPI", "requests", "not a version", "/p/py/poetry.lock"),
		pkg("Go", "golang.org/x/net", "0.20.0", "/p/go/go.mod"),
		pkg("Homebrew-cask", "firefox", "120.0", "/opt/homebrew/Caskroom/firefox"),
		pkg("macOS-app", "com.example", "1.0", "/Applications/Example.app"),
	},
		Changed: map[string][]string{"npm": {"GHSA-bbbb", "GHSA-cccc", "GHSA-dddd", "GHSA-gone"}},
	}
	res := Run(src, in)

	want := []string{
		"PyPI django [GHSA-pppp,PYSEC-2023-1] /p/py/poetry.lock@4.2.1,/p/py2/uv.lock@4.2.1",
		"npm evil [MAL-2026-1] /p/a/package-lock.json@1.0.0 malicious",
		"npm lodash [GHSA-aaaa] /p/a/package-lock.json@4.17.11,/p/b/package-lock.json@4.17.20",
		"npm lodash [GHSA-bbbb] /p/a/package-lock.json@4.17.11",
	}
	if got := strs(res.Matches); !slices.Equal(got, want) {
		t.Errorf("matches\n\t%s\nwant\n\t%s", strings.Join(got, "\n\t"), strings.Join(want, "\n\t"))
	}
	for _, m := range res.Matches {
		if !strings.HasPrefix(m.ID, "F-") {
			t.Errorf("id %q", m.ID)
		}
		for _, l := range m.Locations {
			if l.Relation != "direct" || l.Scope != "production" || len(l.Advisories) == 0 {
				t.Errorf("location %+v", l)
			}
		}
	}
	if dj := res.Matches[0]; !slices.Equal(dj.Aliases, []string{"CVE-2023-5", "GHSA-pppp", "PYSEC-2023-1"}) {
		t.Errorf("aliases %v", dj.Aliases)
	}
	if len(res.Identities) != 4 {
		t.Errorf("%d identities", len(res.Identities))
	}
	if len(res.Withdrawn) != 1 || res.Withdrawn[0].ID != "GHSA-gone" || res.Withdrawn[0].Aliases[0] != "CVE-2020-9" {
		t.Errorf("withdrawn %+v", res.Withdrawn)
	}
	if res.Unsupported["Homebrew-cask"] != 1 || res.Unsupported["macOS-app"] != 1 {
		t.Errorf("unsupported %v", res.Unsupported)
	}
	errs := strings.Join(res.Errors, "\n")
	if !strings.Contains(errs, `requests "not a version"`) || !strings.Contains(errs, "advisories for Go not downloaded yet") {
		t.Errorf("errors:\n%s", errs)
	}

	// The log line covers only what the update brought; the withdrawn
	// record counts nowhere.
	l := res.Log
	if l.Type != "match" || l.NewAdvisories != 3 || l.Affecting != 1 || l.NotInstalled["npm"] != 1 {
		t.Errorf("log %+v", l)
	}
	wantNA := []contract.NotAffected{{Advisory: "GHSA-cccc", Package: "left-pad", Version: "1.3.0", Affected: "<1.0.0"}}
	if !slices.Equal(l.VersionNotAffected, wantNA) {
		t.Errorf("not affected %+v", l.VersionNotAffected)
	}
	if len(res.Activities()) != 0 {
		t.Errorf("activities %+v", res.Activities())
	}

	// Next run: same input, same IDs.
	in.Stored = res.Identities
	again := Run(src, in)
	for i := range again.Matches {
		if again.Matches[i].ID != res.Matches[i].ID {
			t.Errorf("ID changed: %s → %s", res.Matches[i].ID, again.Matches[i].ID)
		}
	}

	// GHSA-bbbb gains the CVE of GHSA-aaaa: the two lodash findings merge
	// into the older ID, and the log records it.
	src["npm"][1].Aliases = []string{"CVE-2021-1"}
	merged := Run(src, in)
	var lodash []Match
	for _, m := range merged.Matches {
		if m.Package == "lodash" {
			lodash = append(lodash, m)
		}
	}
	if len(lodash) != 1 || len(lodash[0].Records) != 2 {
		t.Fatalf("lodash %v", strs(lodash))
	}
	acts := merged.Activities()
	if len(acts) != 1 || acts[0].Type != "identity" || acts[0].Change != "merged" || acts[0].Finding != lodash[0].ID || len(acts[0].From) != 1 {
		t.Errorf("activities %+v", acts)
	}
	// Per location, which advisories hit it.
	if got := lodash[0].Locations[0].Advisories; !slices.Equal(got, []string{"GHSA-aaaa", "GHSA-bbbb"}) {
		t.Errorf("per location %v", got)
	}
}

func TestNotAffectedCap(t *testing.T) {
	src := fakeSource{"npm": nil}
	var changed []string
	var pkgs []Package
	for i := range MaxNotAffected + 10 {
		name := "p" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + itoa(i)
		id := "GHSA-" + itoa(i)
		src["npm"] = append(src["npm"], rec(id, "npm", name, nil, rng(intro("0"), fixed("1.0.0"))))
		pkgs = append(pkgs, pkg("npm", name, "2.0.0", "/l"))
		changed = append(changed, id)
	}
	res := Run(src, Input{Now: t0, Packages: pkgs, Changed: map[string][]string{"npm": changed}})
	if len(res.Log.VersionNotAffected) != MaxNotAffected || res.Log.NewAdvisories != MaxNotAffected+10 || len(res.Matches) != 0 {
		t.Errorf("%d logged, %d new, %d matches", len(res.Log.VersionNotAffected), res.Log.NewAdvisories, len(res.Matches))
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for ; i > 0; i /= 10 {
		s = string(rune('0'+i%10)) + s
	}
	return s
}

// Gemfile.lock lists a gem once per platform: one location.
func TestOneLocationPerFileAndVersion(t *testing.T) {
	src := fakeSource{"RubyGems": {rec("GHSA-n", "RubyGems", "nokogiri", nil, rng(intro("0"), fixed("1.19.3")))}}
	ps := []Package{
		pkg("RubyGems", "nokogiri", "1.16.5", "/a/Gemfile.lock"), pkg("RubyGems", "nokogiri", "1.16.5", "/b/Gemfile.lock"),
		pkg("RubyGems", "nokogiri", "1.16.5", "/a/Gemfile.lock"), pkg("RubyGems", "nokogiri", "1.13.3", "/a/Gemfile.lock"),
	}
	res := Run(src, Input{Packages: ps, Now: t0})
	if len(res.Matches) != 1 {
		t.Fatalf("%+v", res)
	}
	var got []string
	for _, l := range res.Matches[0].Locations {
		got = append(got, l.Path+" "+l.Version)
	}
	if want := []string{"/a/Gemfile.lock 1.13.3", "/a/Gemfile.lock 1.16.5", "/b/Gemfile.lock 1.16.5"}; !slices.Equal(got, want) {
		t.Errorf("%v", got)
	}
}
