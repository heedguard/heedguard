package match

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

// The short way gives what osv-scalibr does, for every ecosystem that takes
// it and also against versions that are not plain.
func TestPlainAsScalibr(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	odd := []string{"", ".", "1.", ".1", "1..2", "v1.2.3", "1.2.3-rc.1", "1.0rc1", "1.0.post1", "1!1.0", "1.0.dev2", "1.0.0+x", "1.2.3.4",
		"1.2.3.4.5.6.7", "0", "00", "1.00", "01.2", "999999999", "1000000000", "4294967296.1", "1.0.0.pre", "27.2", "1000", "\u0661", "1.2.3 "}
	version := func() string {
		if r.IntN(5) == 0 {
			return odd[r.IntN(len(odd))]
		}
		parts := make([]string, 1+r.IntN(5))
		for i := range parts {
			parts[i] = fmt.Sprint([]int{0, 0, 1, 2, 10, 99, r.IntN(1000), r.IntN(1_000_000_000)}[r.IntN(8)])
			if r.IntN(12) == 0 {
				parts[i] = "0" + parts[i]
			}
		}
		return strings.Join(parts, ".")
	}
	for _, eco := range []string{"npm", "PyPI", "Go", "crates.io", "RubyGems", "Node", "CPython", "macOS", "Safari", "VSCode", "VSMarketplace"} {
		short := 0
		for range 20_000 {
			a, b := version(), version()
			if _, ok := parsePlain(eco, a); ok {
				short++
				if !validVersion(eco, a) {
					t.Fatalf("%s: %q is not valid", eco, a)
				}
			}
			got, gotErr := Compare(eco, a, b)
			want, wantErr := 0, errVersion
			if validVersion(eco, a) {
				v, err := parseFull(eco, a)
				if err != nil {
					t.Fatal(err)
				}
				want, wantErr = v.cmp(b)
			}
			if got != want || (gotErr == nil) != (wantErr == nil) {
				t.Fatalf("%s: %q with %q: %d, %v; osv-scalibr says %d, %v", eco, a, b, got, gotErr, want, wantErr)
			}
		}
		if short < 2000 {
			t.Errorf("%s: only %d plain versions tried", eco, short)
		}
	}
}
