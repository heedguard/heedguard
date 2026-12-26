#!/usr/bin/env bash
# Writes Casks/heedguard.rb into a tap checkout from the template and the zip
# that tools/bundle.sh built, and releases.json, which tells the installed
# apps which release is the latest and keeps the ones already withdrawn.
#
#   tools/cask/write.sh TAP_DIR        # the zip in the release of its tag
#   tools/cask/write.sh TAP_DIR file   # file:// to out/, for a local test
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
dir="out/bundle"; base="HeedGuard"
tap="${1:?tap directory}"
zip="$(ls "$repo/$dir/$base"-*.zip | head -1)"
version="$(basename "$zip" .zip)"; version="${version#"$base"-}"
[[ "$version" != *-unsigned ]] || { echo "$zip is not signed" >&2; exit 1; }
case "${2:-}" in
  "")
    [[ "$version" != *-dev.* ]] || { echo "$version is a local build: it is not published" >&2; exit 1; }
    url="https://github.com/heedguard/heedguard/releases/download/v#{version}/$base-#{version}.zip" ;;
  file) url="file://$repo/$dir/$base-#{version}.zip" ;;
  *) echo "usage: tools/cask/write.sh TAP_DIR [file]" >&2; exit 2 ;;
esac
sha="$(shasum -a 256 "$zip" | cut -d' ' -f1)"
[[ "$url" =~ ^(https://|file:///)[^[:space:]\"\'\`\$\\]+$ ]] || { echo "bad url" >&2; exit 2; }
mkdir -p "$tap/Casks"
sed -e "s|@VERSION@|$version|" -e "s|@SHA256@|$sha|" -e "s|@URL@|$url|" \
  "$here/heedguard.rb.in" > "$tap/Casks/heedguard.rb"
python3 -I - "$tap/releases.json" "$version" <<'PY'
import datetime, json, os, re, sys
path, version = sys.argv[1:]
if not re.fullmatch(r"\d+\.\d+\.\d+(-[a-z]+\.\d+)?", version):
    sys.exit(f"{version}: apps only take X.Y.Z or X.Y.Z-beta.N")
withdrawn = []
if os.path.exists(path):
    with open(path) as f:
        withdrawn = json.load(f)["withdrawn"]
if version in withdrawn:
    sys.exit(f"{version} was withdrawn: release another version")
now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
with open(path, "w") as f:
    json.dump({"kind": "heedguard-releases", "schema_version": 1, "updated": now,
               "latest": version, "withdrawn": withdrawn}, f, indent=2)
    f.write("\n")
PY
echo "wrote $tap/Casks/heedguard.rb and releases.json ($version, $sha)"
