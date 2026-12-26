package depscope

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func classifyFile(t *testing.T, name, content string) (*Lockfile, time.Duration) {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	l, err := Classify(p)
	if err != nil {
		t.Fatal(err)
	}
	return l, time.Since(start)
}

// A yarn.lock with an entry without a name made the parser panic, and with
// it the scan of the whole Mac.
func TestYarnEntryWithoutName(t *testing.T) {
	l, _ := classifyFile(t, "yarn.lock", "a@1:\n  version \"1.0.0\"\n:\n  version \"1\"\n")
	if e := l.Lookup("a", "1.0.0"); e.Version != "1.0.0" {
		t.Errorf("%+v", e)
	}
}

// The time to classify grows with the lockfile, not with its square: these
// took minutes, for files a repo can hold. The limit is far above
// what they take now, well under a second.
func TestHostileSizes(t *testing.T) {
	const n = 20_000
	var b strings.Builder
	b.WriteString(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"r0":"1"`)
	for i := 1; i < n; i++ {
		fmt.Fprintf(&b, `,"r%d":"1"`, i)
	}
	b.WriteString("}}")
	for i := range n {
		fmt.Fprintf(&b, `,"node_modules/r%d":{"version":"1.0.0","dependencies":{"c0":"1"}},"node_modules/c%d":{"version":"1.0.0","dependencies":{"c%d":"1"}}`, i, i, i+1)
	}
	b.WriteString("}}")
	l, d := classifyFile(t, "package-lock.json", b.String())
	if d > 20*time.Second {
		t.Errorf("many roots over a long chain: %v", d)
	}
	if e := l.Lookup(fmt.Sprintf("c%d", n-1), "1.0.0"); e.Relation != Transitive || len(e.Via) != maxVia {
		t.Errorf("last of the chain: %s via %d", e.Relation, len(e.Via))
	}

	deep := strings.Repeat("a/", 50_000) + "a"
	if _, d := classifyFile(t, "bun.lock", `{"lockfileVersion":1,"packages":{"`+deep+`":["x@1.0.0","",{"dependencies":{"z":"1"}}]}}`); d > 20*time.Second {
		t.Errorf("a very deep bun entry: %v", d)
	}
}
