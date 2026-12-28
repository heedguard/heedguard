package findings

import (
	"slices"
	"time"

	"github.com/heedguard/heedguard/internal/contract"
	"github.com/heedguard/heedguard/internal/level"
	"github.com/heedguard/heedguard/internal/store"
)

// CheckChanges is the not verifiable check that says that what changed on
// this Mac between scans could not be looked for.
const CheckChanges = "changes"

func isWatch(n contract.NotVerifiable) bool { return n.Check == CheckChanges }

// WatchFailed says whether f has that check.
func WatchFailed(f *contract.Findings) bool {
	return f != nil && slices.ContainsFunc(f.NotVerifiable, isWatch)
}

// NoteWatch writes in findings.json that looking for changes failed, or that
// it works again when failure is nil. Without a findings.json it does nothing.
func NoteWatch(st *store.Store, failure error, now time.Time) error {
	if err := st.Lock(); err != nil {
		return err
	}
	defer st.Unlock()
	f, err := Read(st)
	if err != nil || f == nil || WatchFailed(f) == (failure != nil) {
		return err
	}
	f.NotVerifiable = slices.DeleteFunc(f.NotVerifiable, isWatch)
	if failure != nil {
		f.NotVerifiable = append(f.NotVerifiable, contract.NotVerifiable{Machine: "local", Check: CheckChanges, Reason: "failed", Detail: failure.Error()})
	}
	f.Summary = level.Summarize(f.Findings, f.Summary.Packages, len(f.NotVerifiable), now)
	return Write(st, f)
}
