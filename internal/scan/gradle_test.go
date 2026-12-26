package scan

import (
	"testing"

	"github.com/heedguard/heedguard/internal/walk"
)

func TestGradle(t *testing.T) {
	got := gradle([]walk.Candidate{
		{Path: "/r/a/build.gradle", Ecosystem: "Maven", Kind: "manifest"},
		{Path: "/r/a/app/build.gradle.kts", Ecosystem: "Maven", Kind: "manifest"},
		{Path: "/r/b/build.gradle.kts", Ecosystem: "Maven", Kind: "manifest"},
		{Path: "/r/b/gradle.lockfile", Ecosystem: "Maven", Kind: "lockfile"},
		{Path: "/r/c/Cargo.lock", Ecosystem: "crates.io", Kind: "lockfile"},
	})
	if len(got) != 2 || got[0].Reason != "no_lockfile" || got[0].Detail != "2 builds" || got[1].Reason != "unsupported" || got[1].Detail != "1 build" {
		t.Errorf("%+v", got)
	}
	if got := gradle([]walk.Candidate{{Path: "/r/package-lock.json", Ecosystem: "npm", Kind: "lockfile"}}); got != nil {
		t.Errorf("no gradle: %+v", got)
	}
}
