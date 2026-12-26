package scan

import (
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/match"
)

// An advisory left out of the match is logged once per version of its
// record, not at every scan.
func TestRejectOnce(t *testing.T) {
	t1 := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)
	t2 := t1.Add(24 * time.Hour)
	now := []match.Rejected{{ID: "PYSEC-1", Modified: t1, Reason: "bad"}, {ID: "PYSEC-2", Modified: t1, Reason: "bad"}}
	known, lines := rejectOnce(nil, now)
	if len(known) != 2 || len(lines) != 2 || lines[0].Type != "error" || lines[0].Source != "advisory" || lines[0].Check != "PYSEC-1" {
		t.Fatalf("first: %+v %+v", known, lines)
	}
	known, lines = rejectOnce(known, now)
	if len(known) != 2 || len(lines) != 0 {
		t.Fatalf("again: %+v %+v", known, lines)
	}
	// A new version of the record is said again.
	known, lines = rejectOnce(known, []match.Rejected{{ID: "PYSEC-1", Modified: t2, Reason: "bad"}})
	if len(known) != 3 || len(lines) != 1 {
		t.Fatalf("modified: %+v %+v", known, lines)
	}
	many := make([]contract.RejectedAdvisory, MaxRejected)
	for i := range many {
		many[i] = contract.RejectedAdvisory{ID: "X", Modified: t1.Add(time.Duration(i) * time.Second)}
	}
	if known, _ = rejectOnce(many, now); len(known) != MaxRejected || known[len(known)-1].ID != "PYSEC-2" {
		t.Fatalf("bounded: %d", len(known))
	}
}
