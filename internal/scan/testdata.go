package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/heedguard/heedguard/internal/findings"
)

// testDataDirs are the folder names that hold a project's test inputs, such
// as lockfiles with known vulnerable packages on purpose.
var testDataDirs = []string{"testdata", "fixtures", "__fixtures__"}

// installedDirs next to a lockfile mean its packages are on disk: then it
// is not test data, whatever its folder.
var installedDirs = []string{"node_modules", ".venv"}

// exists is os.Lstat; a seam for the tests.
var exists = func(p string) bool { _, err := os.Lstat(p); return err == nil }

// testDataOf says whether a package's location is test data: a lockfile
// under a folder the user marked (Marked) or under one of testDataDirs
// inside its repo (Auto), with nothing installed next to it. Anything else
// is not, so a finding is hidden only when every location says so.
func testDataOf(p *Package, marked []string) findings.TestData {
	if p == nil || !(strings.HasSuffix(p.Source, "lockfile") || p.Source == "go-mod") || p.Machine != "" {
		return findings.NotTestData
	}
	dir := filepath.Dir(p.Path)
	for _, d := range installedDirs {
		if exists(filepath.Join(dir, d)) {
			return findings.NotTestData
		}
	}
	for _, m := range marked {
		if strings.HasPrefix(p.Path, m+string(filepath.Separator)) {
			return findings.MarkedTestData
		}
	}
	// By name only inside a repo: outside one, a folder above the
	// project (~/Developer/fixtures/app) could hide all of it.
	if p.Repo == "" {
		return findings.NotTestData
	}
	rel, err := filepath.Rel(p.Repo, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return findings.NotTestData
	}
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if slices.Contains(testDataDirs, seg) {
			return findings.AutoTestData
		}
	}
	return findings.NotTestData
}
