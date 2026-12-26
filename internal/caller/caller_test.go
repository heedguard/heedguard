package caller

import "testing"

func TestFromApp(t *testing.T) {
	oldVerify, oldParent := verify, parent
	t.Cleanup(func() { verify, parent = oldVerify, oldParent })

	pids := []int{4242, 4242}
	parent = func() int { p := pids[0]; pids = pids[1:]; return p }
	verify = func(pid int) bool { return pid == 4242 }
	if !FromApp() {
		t.Error("signed parent refused")
	}
	// The parent exited during the check: reparented to launchd.
	pids = []int{4242, 1}
	if FromApp() {
		t.Error("a parent that changed was accepted")
	}
	pids = []int{1}
	if FromApp() {
		t.Error("launchd accepted")
	}
	pids = []int{77, 77}
	if FromApp() {
		t.Error("unsigned parent accepted")
	}
}

// The test binary's parent is go test, never the app.
func TestRealParentIsNotTheApp(t *testing.T) {
	if FromApp() {
		t.Error("go test passed for the app")
	}
}

func TestRequirement(t *testing.T) {
	want := `anchor apple generic and identifier "dev.heedguard.app" and certificate leaf[subject.OU] = "9DRW3GY233"`
	if Requirement() != want {
		t.Errorf("%s", Requirement())
	}
}
