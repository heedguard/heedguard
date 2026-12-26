#!/usr/bin/env bash
# Builds HeedGuard.app: the SwiftUI app, the engine in Contents/MacOS and the
# LaunchAgent the app registers with SMAppService.
# Both binaries are universal (arm64 and x86_64), signed with the Developer ID,
# hardened runtime and a secure timestamp, without entitlements. With
# --notarize, the zip goes to notarytool, the ticket is stapled to the app and
# the app is zipped again. Signing and notarizing happen on the maintainer's
# Mac; notarytool reads the keychain profile, so --notarize runs
# in the maintainer's own terminal.
#
#   tools/bundle.sh --version 0.2.0 [--notarize | --unsigned]
#
# --unsigned stops before signing, from any commit: anyone can compare that
# app with a published one (docs/verify-release.md).
#
# Output in out/bundle/: HeedGuard.app, HeedGuard-<version>.zip and its
# SHA-256, which tools/cask/write.sh puts in the cask.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

identity="Developer ID Application: Sergio Garcia Mondaray (9DRW3GY233)"
team="9DRW3GY233"
profile="heedguard-notary"
version=""
notarize=0
unsigned=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) version="${2:-}"; shift ;;
    --notarize) notarize=1 ;;
    --unsigned) unsigned=1 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
[[ "$version" =~ ^([0-9]+\.[0-9]+\.[0-9]+)(-[0-9A-Za-z.]+)?$ ]] && [[ $((notarize + unsigned)) -lt 2 ]] || { echo "usage: tools/bundle.sh --version X.Y.Z [--notarize | --unsigned]" >&2; exit 2; }
short="${BASH_REMATCH[1]}"

# A release is built from a clean, pushed main: what is signed is what is in
# the repo.
if [[ -z "${HEEDGUARD_RELEASE_DIRTY:-}" && $unsigned == 0 ]]; then
  [[ -z "$(git status --porcelain)" ]] || { echo "the working tree has changes" >&2; exit 1; }
  [[ "$(git rev-parse --abbrev-ref HEAD)" == main ]] || { echo "not on main" >&2; exit 1; }
  git fetch -q origin main
  [[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/main)" ]] || { echo "main is not origin/main" >&2; exit 1; }
fi

out="out/bundle"
app="$out/HeedGuard.app"
rm -rf "$out" && mkdir -p "$out/tmp" "$app/Contents/MacOS" "$app/Contents/Resources" "$app/Contents/Library/LaunchAgents"
commit="$(git rev-parse --short=12 HEAD)"

# Engine: static Go binary from vendor/, no CGO, the version linked in.
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -mod=vendor -trimpath \
    -ldflags="-s -w -X github.com/heedguard/heedguard/internal/version.Version=$version -X github.com/heedguard/heedguard/internal/caller.TeamID=$team" \
    -o "$out/tmp/heedguard-$arch" ./cmd/heedguard
done
# What the engine links, with its licenses: "About HeedGuard" opens it.
python3 -I tools/thirdparty.py "$app/Contents/Resources/ThirdPartyLicenses.txt" "$out/tmp/heedguard-arm64" "$out/tmp/heedguard-amd64"
lipo -create -output "$app/Contents/MacOS/heedguard" "$out/tmp/heedguard-arm64" "$out/tmp/heedguard-amd64"

# App: SwiftPM release build, both architectures. Reproducible from any
# folder with the same Xcode: the linker leaves out the debug map,
# which names every object file by its absolute path, and the compiler
# writes the sources' folder as /heedguard.
swift build --package-path app -c release --arch arm64 --arch x86_64 --product HeedGuard \
  --scratch-path "$out/tmp/swift" -Xlinker -S -Xswiftc -file-prefix-map -Xswiftc "$PWD=/heedguard" >/dev/null
products="$(swift build --package-path app -c release --arch arm64 --arch x86_64 \
  --scratch-path "$out/tmp/swift" --show-bin-path)"
# The app's executable is HeedGuardApp: on a case-insensitive volume,
# HeedGuard and the engine's heedguard would be the same file.
cp "$products/HeedGuard" "$app/Contents/MacOS/HeedGuardApp"
for b in "$products"/*.bundle; do
  [[ -e "$b" ]] && cp -R "$b" "$app/Contents/Resources/"
done
for bin in HeedGuardApp heedguard; do
  archs="$(lipo -archs "$app/Contents/MacOS/$bin")"
  [[ "$archs" == *arm64* && "$archs" == *x86_64* ]] || { echo "$bin is not universal: $archs" >&2; exit 1; }
done

# The build number only grows: the count of commits on main, after the ones
# of the betas, which were built from another repo.
build="$((1000 + $(git rev-list --count HEAD)))"
sed -e "s/@VERSION@/$short/" app/bundle/Info.plist.in > "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string "$build" "$app/Contents/Info.plist"
cp app/bundle/dev.heedguard.agent.plist "$app/Contents/Library/LaunchAgents/"
cp app/icon/AppIcon.icns "$app/Contents/Resources/"   # rendered by tools/icon.sh
for l in app/bundle/*.lproj; do cp -R "$l" "$app/Contents/Resources/"; done
plutil -lint "$app/Contents/Info.plist" "$app/Contents/Library/LaunchAgents/"*.plist "$app/Contents/Resources/"*.lproj/InfoPlist.strings >/dev/null
rm -rf "$out/tmp"

if [[ $unsigned == 1 ]]; then
  echo "built $app from $commit, unsigned"
  exit 0
fi

# Sign inside out: the engine, then the app, which seals the engine and the
# agent's plist.
codesign --force --timestamp --options runtime --identifier dev.heedguard.engine \
  --sign "$identity" "$app/Contents/MacOS/heedguard"
codesign --force --timestamp --options runtime --sign "$identity" "$app"
codesign --verify --strict --deep --verbose=2 "$app"
for bin in "$app" "$app/Contents/MacOS/heedguard"; do
  # Captured first: grep -q would close the pipe early and pipefail fail it.
  info="$(codesign -dv "$bin" 2>&1)"
  [[ "$info" == *"TeamIdentifier=$team"* ]] || { echo "$bin signed by another team" >&2; exit 1; }
done
[[ "$("$app/Contents/MacOS/heedguard" version)" == "heedguard $version" ]] || { echo "the engine reports another version" >&2; exit 1; }

zip="$out/HeedGuard-$version.zip"
ditto -c -k --keepParent "$app" "$zip"
if [[ $notarize == 1 ]]; then
  xcrun notarytool submit "$zip" --keychain-profile "$profile" --wait | tee "$out/notarytool.log"
  grep -q 'status: Accepted' "$out/notarytool.log" || { echo "notarization was not accepted" >&2; exit 1; }
  xcrun stapler staple "$app"
  xcrun stapler validate "$app"
  rm "$zip" && ditto -c -k --keepParent "$app" "$zip"   # again, with the ticket stapled
  spctl -a -vv -t exec "$app" 2>&1 | tee "$out/spctl.log"
  grep -q 'source=Notarized Developer ID' "$out/spctl.log" || { echo "Gatekeeper does not accept the app" >&2; exit 1; }
fi
sha="$(shasum -a 256 "$zip" | cut -d' ' -f1)"
echo "$sha  HeedGuard-$version.zip" > "$zip.sha256"
echo "built $zip from $commit"
echo "sha256 $sha"
[[ $notarize == 1 ]] || echo "not notarized: run again with --notarize in your terminal before publishing"
