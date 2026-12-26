package match

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/heedguard/heedguard/internal/advisories"
)

func loadRecord(t *testing.T, id string) *advisories.Record {
	t.Helper()
	b, err := os.ReadFile("testdata/" + id + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var r advisories.Record
	if err := json.Unmarshal(b, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

// PyTorch's advisories close their ranges at "2.6.0-cu124" or "2.6.0-NA",
// which PEP 440 does not admit; they read as builds of 2.6.0.
func TestPyTorchBuildLabels(t *testing.T) {
	src := fakeSource{"PyPI": {loadRecord(t, "PYSEC-2025-189"), loadRecord(t, "PYSEC-2025-192")}}
	for _, tc := range []struct {
		version string
		want    int
	}{
		{"2.8.0", 0}, {"2.6.1", 0}, {"2.6.0.post1", 0}, {"2.6.0", 2}, {"2.5.1", 2}, {"1.13.0", 2},
	} {
		res := Run(src, Input{Now: t0, Packages: []Package{pkg("PyPI", "torch", tc.version, "/p/ml/uv.lock")}})
		if len(res.Errors) > 0 || len(res.Rejected) > 0 {
			t.Errorf("torch %s: errors %v, rejected %v", tc.version, res.Errors, res.Rejected)
		}
		n := 0
		for _, m := range res.Matches {
			n += len(m.Records)
		}
		if n != tc.want {
			t.Errorf("torch %s: %d advisories, want %d", tc.version, n, tc.want)
		}
	}
}

func TestLocalLabel(t *testing.T) {
	for in, want := range map[string]string{
		"2.6.0-cu124": "2.6.0+cu124",
		"2.6.0-NA":    "2.6.0+na",
		"2.6.0":       "2.6.0",
		"2.6.0-1":     "2.6.0-1",    // a valid post-release
		"2.6.0-rc1":   "2.6.0-rc1",  // a valid prerelease
		"2.6.0-cu-1":  "2.6.0-cu-1", // not that shape: rejected
		"latest-x":    "latest-x",   // not that shape: rejected
		"":            "",
	} {
		if got := localLabel("PyPI", in); got != want {
			t.Errorf("localLabel(%q) = %q, want %q", in, got, want)
		}
	}
	if got := localLabel("npm", "2.6.0-cu124"); got != "2.6.0-cu124" {
		t.Errorf("npm: %q", got)
	}
}

// A range the ecosystem cannot compare leaves the advisory out, once, and
// is not a match error.
func TestUncomparableRangeIsRejected(t *testing.T) {
	bad := rec("PYSEC-bad", "PyPI", "torch", nil, rng(intro("0"), fixed("not a version")))
	good := rec("PYSEC-good", "PyPI", "torch", nil, rng(intro("0"), fixed("3.0")))
	src := fakeSource{"PyPI": {bad, good}}
	res := Run(src, Input{Now: t0, Packages: []Package{
		pkg("PyPI", "torch", "2.8.0", "/p/a/uv.lock"),
		pkg("PyPI", "torch", "2.7.0", "/p/b/uv.lock"),
	}})
	if len(res.Errors) > 0 {
		t.Errorf("errors: %v", res.Errors)
	}
	if len(res.Rejected) != 1 || res.Rejected[0].ID != "PYSEC-bad" || !strings.Contains(res.Rejected[0].Reason, "not a version") {
		t.Errorf("rejected: %+v", res.Rejected)
	}
	if len(res.Matches) != 1 || len(res.Matches[0].Records) != 1 || res.Matches[0].Records[0].ID != "PYSEC-good" {
		t.Errorf("matches: %v", strs(res.Matches))
	}
}
