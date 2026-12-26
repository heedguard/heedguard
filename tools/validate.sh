#!/usr/bin/env bash
# Every test and check. Usage: tools/validate.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

step() { printf '\n== %s\n' "$*"; }

step "tools: unit tests"
PYTHONDONTWRITEBYTECODE=1 python3 -I -m unittest discover -s tools/tests -q


if [[ -f go.mod ]]; then
  export CGO_ENABLED=0
  step "go: format, build, vet and tests"
  # Every tracked Go file of the engine; vendor/ is not ours.
  unformatted="$(git ls-files -z -- 'cmd/*.go' 'internal/*.go' | xargs -0 gofmt -l)"
  [[ -z "$unformatted" ]] || { echo "gofmt needed:" >&2; echo "$unformatted" >&2; exit 1; }
  go build ./...
  go vet ./...
  go test ./...  # includes the detection corpus, testdata/corpus

  step "go: resource budgets"
  # Scan and update of the reference corpus in a child process each, against
  # the budgets of internal/budget. About 10 s.
  HEEDGUARD_BUDGET=1 go test -count=1 -run '^TestBudgets$' -v ./internal/cli | grep -E 'budget_test|^(ok|FAIL|---)'

  step "go: dependencies"
  go mod verify
  go mod tidy -diff  # go.mod and go.sum list exactly what the code imports
  if [[ -d vendor ]]; then
    # vendor/ must be byte for byte what go.mod and go.sum produce: no hand edits.
    fresh="$(mktemp -d)/vendor"
    go mod vendor -o "$fresh"
    diff -r vendor "$fresh" || { echo "vendor/ is out of date: run go mod vendor" >&2; exit 1; }
    go build -mod=vendor ./...
    step "go: vendor licenses"
    python3 -I tools/vendorlicenses.py vendor
  fi

  step "go: govulncheck"
  PATH="$PATH:$(go env GOPATH)/bin"  # where go install leaves it
  if ! command -v govulncheck >/dev/null; then
    echo "govulncheck is missing: go install golang.org/x/vuln/cmd/govulncheck@latest" >&2
    exit 1
  fi
  govulncheck ./...
fi

# The app: a Swift package with no third-party dependencies.
if [[ -f app/Package.swift ]]; then
  step "swift: no third-party packages"
  if grep -q '\.package(' app/Package.swift; then
    echo "app/Package.swift declares a package dependency" >&2
    exit 1
  fi
  # Interface strings live in the String Catalog of HeedGuardKit:
  # the SwiftUI layer passes L("key"), never a literal.
  step "swift: no interface strings outside the catalog"
  if grep -nE '\b(Text|Button|Label|Toggle|Section|Menu|MenuBarExtra|Window|Link|TextField|Picker)\(\s*"|\.(help|accessibilityLabel|accessibilityHint|navigationTitle)\(\s*"' \
      -r app/Sources/HeedGuard --include='*.swift'; then
    echo "an interface string outside the catalog: use L(\"key\") and add the key to Localizable.xcstrings" >&2
    exit 1
  fi
  step "swift: build and tests"
  swift build --package-path app
  swift test --package-path app
fi

# The website: heedguard.com.
if [[ -f site/hugo.toml ]]; then
  step "site: build, no scripts, nothing from other hosts"
  if ! command -v hugo >/dev/null; then
    echo "hugo is missing: brew install hugo" >&2
    exit 1
  fi
  hugo --source site --quiet --cleanDestinationDir --panicOnWarning
  python3 -I tools/sitecheck.py out/site
fi

printf '\nOK: validation passed\n'
