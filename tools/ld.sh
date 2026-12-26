#!/bin/bash
# The linker of tools/bundle.sh: Apple's ld without the run path that SwiftPM
# adds to Xcode's own folder. The app loads nothing from there, and the path
# would make the binary depend on where Xcode is installed.
# That path also says which Xcode is building, and its ld is the one to use:
# the build does not pass DEVELOPER_DIR on, so xcrun would find the default one.
set -euo pipefail
args=()
ld=""
while [[ $# -gt 0 ]]; do
  if [[ "$1" == -rpath && "${2:-}" == */XcodeDefault.xctoolchain/* ]]; then
    ld="${2%%/XcodeDefault.xctoolchain/*}/XcodeDefault.xctoolchain/usr/bin/ld"
    shift 2
  else
    args+=("$1")
    shift
  fi
done
[[ -x "$ld" ]] || { echo "tools/ld.sh: no run path into Xcode to take its ld from" >&2; exit 1; }
exec "$ld" "${args[@]}"
