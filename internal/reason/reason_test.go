package reason

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The codes are a contract with the app, which has a text for each one
// (testdata/contract/reasons.json: code and number of arguments).
func TestCodesMatchTheContract(t *testing.T) {
	b, err := os.ReadFile("../../testdata/contract/reasons.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]int
	if err := json.Unmarshal(b, &want); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for code, text := range Texts {
		got[code] = strings.Count(text, "%s")
		if strings.Count(text, "%") != got[code] {
			t.Errorf("%s: only %%s: %q", code, text)
		}
	}
	if !reflect.DeepEqual(got, want) {
		for c := range got {
			if n, ok := want[c]; !ok || n != got[c] {
				t.Errorf("%s: %d arguments, reasons.json has %d", c, got[c], n)
			}
		}
		t.Errorf("%d codes, reasons.json has %d", len(got), len(want))
	}
}

func TestReason(t *testing.T) {
	r := New("range_parent", "tar", "8.0.0", "x")
	if r.Text != "tar 8.0.0 does not fit the range x declares: it must be updated first" || r.Code != "range_parent" || len(r.Args) != 3 {
		t.Errorf("%+v", r)
	}
	if got := From(r); !reflect.DeepEqual(got, r) {
		t.Errorf("%+v", got)
	}
	// Wrapped or foreign errors keep their whole text, without a code.
	for _, err := range []error{errors.New("boom"), fmt.Errorf("more: %w", r)} {
		if got := From(err); got.Code != "" || got.Text != err.Error() {
			t.Errorf("%+v", got)
		}
	}
}
