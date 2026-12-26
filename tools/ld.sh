#!/bin/bash
# The linker of tools/bundle.sh: Apple's ld without the run path that SwiftPM
# adds to Xcode's own folder. The app loads nothing from there, and the path
# would make the binary depend on where Xcode is installed.
set -euo pipefail
args=()
while [[ $# -gt 0 ]]; do
  if [[ "$1" == -rpath && "${2:-}" == */XcodeDefault.xctoolchain/* ]]; then
    shift 2
  else
    args+=("$1")
    shift
  fi
done
exec "$(xcrun --find ld)" "${args[@]}"
