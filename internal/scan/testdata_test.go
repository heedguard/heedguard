package scan

import (
	"testing"

	"github.com/heedguard/heedguard/internal/findings"
)

// A lockfile is test data under testdata, fixtures or __fixtures__ inside
// its repo, or under a marked folder, unless its packages are installed
// next to it; nothing else is.
func TestTestDataOf(t *testing.T) {
	installed := map[string]bool{"/r/app/fixtures/live/node_modules": true}
	old := exists
	exists = func(p string) bool { return installed[p] }
	t.Cleanup(func() { exists = old })
	marked := []string{"/r/app/corpus"}
	lock := func(path string) *Package {
		return &Package{Source: "npm-lockfile", Path: path, Repo: "/r/app"}
	}
	for _, c := range []struct {
		name string
		p    *Package
		want findings.TestData
	}{
		{"testdata", lock("/r/app/testdata/npm/package-lock.json"), findings.AutoTestData},
		{"nested fixtures", lock("/r/app/test/fixtures/a/yarn.lock"), findings.AutoTestData},
		{"__fixtures__", lock("/r/app/src/__fixtures__/pnpm-lock.yaml"), findings.AutoTestData},
		{"marked", lock("/r/app/corpus/x/package-lock.json"), findings.MarkedTestData},
		{"marked prefix is not a folder", lock("/r/app/corpus2/package-lock.json"), findings.NotTestData},
		{"installed next to it", lock("/r/app/fixtures/live/package-lock.json"), findings.NotTestData},
		{"the project's own", lock("/r/app/package-lock.json"), findings.NotTestData},
		{"word in a name", lock("/r/app/testdata-tools/package-lock.json"), findings.NotTestData},
		{"above the repo", &Package{Source: "npm-lockfile", Path: "/fixtures/r/app/package-lock.json", Repo: "/fixtures/r/app"}, findings.NotTestData},
		{"not in a repo", &Package{Source: "npm-lockfile", Path: "/r/fixtures/package-lock.json"}, findings.NotTestData},
		{"not in a repo, marked", &Package{Source: "npm-lockfile", Path: "/r/app/corpus/package-lock.json"}, findings.MarkedTestData},
		{"installed globally", &Package{Source: "npm-global", Path: "/r/app/testdata/node_modules/x/package.json"}, findings.NotTestData},
		{"a server's", &Package{Source: "npm-lockfile", Path: "/srv/testdata/package-lock.json", Machine: "web"}, findings.NotTestData},
		{"none", nil, findings.NotTestData},
	} {
		if got := testDataOf(c.p, marked); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
