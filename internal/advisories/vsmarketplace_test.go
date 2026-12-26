package advisories

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// RemovedPackages.md is untrusted: rows that do not fit are skipped, a
// malware removal is malicious and others are not, and a list that
// shrinks to under half is rejected.
func TestParseRemoved(t *testing.T) {
	body := "# History\n\nSome text | with a pipe\n\n| Extension Identifier | Removal Date | Type |\n|---|---|---|\n" +
		"| sternisha.Pink-Theme| 12/11/2026| Malware|\n" +
		"| rufp.rufp-plugin\t| 12/11/2026\t| Untrustworthy |\n" +
		"| a.b | 1/2/2026 | Impersonation, Malware |\n" +
		"| a.b | 1/1/2025 | Spam |\n" + // repeated: the first row wins
		"| owner.req | 3/4/2026 | OwnerRequest |\n" +
		"| bad id | 1/1/2026 | Malware |\n" +
		"| x.$(rm) | 1/1/2026 | Malware |\n" +
		"| ok.date | 2026-01-01 | Malware |\n" +
		"| two.cells | 1/1/2026 |\n" +
		"| c.d | 13/45/2026 | Spam |\n"
	recs, skipped, err := parseRemoved([]byte(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, id := range []string{"MAL-VSM-sternisha.pink-theme", "VSM-rufp.rufp-plugin", "MAL-VSM-a.b", "VSM-owner.req"} {
		r := recs[id]
		if r == nil {
			t.Errorf("%s missing", id)
			continue
		}
		got = append(got, fmt.Sprintf("%s %v %s %s", id, r.Malicious(), r.Affected[0].Package.Name, r.Published.Format("2006-01-02")))
	}
	want := []string{
		"MAL-VSM-sternisha.pink-theme true sternisha.Pink-Theme 2026-12-11",
		"VSM-rufp.rufp-plugin false rufp.rufp-plugin 2026-12-11",
		"MAL-VSM-a.b true a.b 2026-01-02",
		"VSM-owner.req false owner.req 2026-03-04",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if len(recs) != 5 || skipped != 5 { // VSM-a.b is the repeated row's
		t.Errorf("%d records, %d skipped", len(recs), skipped)
	}
	if v, err := parseVersionOf(recs["VSM-rufp.rufp-plugin"]); err != nil || v != "0" {
		t.Errorf("range: %q %v", v, err)
	}

	// A list that shrinks to under half of the copy is rejected.
	old := map[string]*Record{}
	for i := range 20 {
		old[fmt.Sprintf("VSM-x.y%d", i)] = &Record{}
	}
	if _, _, err := parseRemoved([]byte(body), old); !errors.Is(err, ErrRejected) {
		t.Errorf("shrunk list: %v", err)
	}
	if _, _, err := parseRemoved([]byte("<html>not found</html>"), nil); !errors.Is(err, ErrRejected) {
		t.Errorf("not the list: %v", err)
	}
}

func parseVersionOf(r *Record) (string, error) {
	if r == nil || len(r.Affected) != 1 || len(r.Affected[0].Ranges) != 1 || len(r.Affected[0].Ranges[0].Events) != 1 {
		return "", errors.New("shape")
	}
	return r.Affected[0].Ranges[0].Events[0].Introduced, nil
}
