// Package corpus holds the detection corpus tests: known
// vulnerable packages in every supported lockfile format, run through the
// whole engine (walk, inventory, dependency scope, advisory cache, match).
// A missing detection fails the build.
//
// The corpus lives in testdata/corpus at the repository root. Its advisory
// records are a snapshot from osv.dev, so the test needs no network; the
// oracle (HEEDGUARD_ORACLE=1) compares the engine with osv.dev's own
// matching and with grype when it is installed, and refreshes the snapshot.
package corpus
