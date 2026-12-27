package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
)

// The files are written as a stream, but they must be byte for byte what
// json.MarshalIndent gives: the app and older engines read them, and
// decisions.json is checked by its hash.
func TestEncodeJSONMatchesMarshalIndent(t *testing.T) {
	type inner struct {
		M map[string]any `json:"m,omitempty"`
		T *time.Time     `json:"t,omitempty"`
		Z time.Time      `json:"z,omitzero"`
	}
	at := time.Date(2026, 12, 27, 10, 0, 0, 123, time.UTC)
	docs := map[string]any{
		"strings": []string{"<a href='x'>&</a>", "\u2028\u2029", "bad\xffutf8", "\x00\x1b\"\\/", "ñ😀", ""},
		"empty":   map[string]any{"a": []int{}, "b": map[string]int{}, "c": []int(nil), "d": map[string]int(nil), "e": struct{}{}},
		"nested":  []inner{{}, {M: map[string]any{"z": 1.0, "a": []any{1e21, 1e-7, -0.5, true, nil}}, T: &at, Z: at}},
		"raw":     map[string]any{"r": json.RawMessage(`{"b":[1,2,{}],"a":"<"}`), "bytes": []byte("hi"), "array": [2]byte{1, 2}},
	}
	files, err := filepath.Glob("../../testdata/contract/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no contract examples: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var h contract.Header
		if err := json.Unmarshal(b, &h); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		var v any = new(any)
		switch h.Kind {
		case contract.KindFindings:
			v = new(contract.Findings)
		case contract.KindState:
			v = new(contract.State)
		case contract.KindDecisions:
			v = new(contract.Decisions)
		case contract.KindConfig:
			v = new(contract.Config)
		}
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		docs[filepath.Base(f)] = v
	}
	for name, v := range docs {
		want, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got bytes.Buffer
		if err := encodeJSON(&got, v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(got.Bytes(), append(want, '\n')) {
			t.Errorf("%s differs from MarshalIndent:\n%s\nwant\n%s", name, got.Bytes(), want)
		}
	}
}

// A document that fails half way must not replace the file or leave the
// temporary one behind.
func TestFailedEncodingKeepsTheOldFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.json")
	if err := writeAtomic(path, []byte("old")); err != nil {
		t.Fatal(err)
	}
	s := &Store{Paths: Paths{Data: dir}}
	if err := s.WriteJSON("x.json", 1); !errors.Is(err, ErrNotLocked) {
		t.Fatalf("without the lock: %v", err)
	}
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	defer s.Unlock()
	if err := s.WriteJSON("x.json", []any{make([]string, 100000), make(chan int)}); err == nil {
		t.Fatal("a channel was encoded")
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Errorf("the old file changed: %.40q", b)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".x.json.tmp-*")); len(left) > 0 {
		t.Errorf("temporary files left: %v", left)
	}
}
