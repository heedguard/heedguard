// Package version holds the engine version, set at link time:
//
//	go build -ldflags "-X github.com/heedguard/heedguard/internal/version.Version=1.2.3" ./cmd/heedguard
package version

// Version is "dev" in local builds.
var Version = "dev"
