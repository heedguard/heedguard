package schedule

import (
	"os"
	"strings"
	"testing"
)

// The app's LaunchAgent (app/bundle) wakes the engine every 15
// minutes and at login, in the background; run decides what is due.
func TestBundledAgent(t *testing.T) {
	data, err := os.ReadFile("../../app/bundle/dev.heedguard.agent.plist")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<key>BundleProgram</key><string>Contents/MacOS/heedguard</string>",
		"<string>run</string>",
		"<key>StartInterval</key><integer>900</integer>",
		"<key>RunAtLoad</key><true/>",
		"<key>ProcessType</key><string>Background</string>",
		"<key>LowPriorityIO</key><true/>",
		"<key>Nice</key><integer>10</integer>",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("bundled agent lacks %s", want)
		}
	}
}
