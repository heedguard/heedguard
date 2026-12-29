#!/usr/bin/env bash
# Builds HeedGuard.app: the SwiftUI app, the engine in Contents/MacOS and the
# LaunchAgent the app registers with SMAppService.
# Both binaries are universal (arm64 and x86_64).
#
#   tools/bundle.sh --version 0.2.0 --unsigned     # build, do not sign
#   tools/bundle.sh --version 0.2.0 [--notarize]   # build, compare with CI's, sign CI's
#   tools/bundle.sh --version 0.2.0-dev.1 --local [--notarize]   # build and sign, for tests
#
# --unsigned stops before signing, from any commit: the release workflow runs
# it, and anyone can compare that app with a published one
# (docs/verify-release.md).
#
# With only a version, it signs a release:
#   1. downloads the unsigned app that the release workflow built from the tag,
#      and checks its provenance;
#   2. builds the tag here too, from a clean clone, and stops unless
#      tools/sigdiff.py finds both the same: a build altered in GitHub is not
#      signed;
#   3. signs CI's app, not the one built here, with the Developer ID, hardened
#      runtime and a secure timestamp, without entitlements, and checks that
#      nothing but the signature changed.
# It needs the Xcode of .github/workflows/release.yml: another one builds
# another app, and then nothing is signed.
#
# With --notarize, the zip goes to notarytool, the ticket is stapled to the app
# and the app is zipped again. Signing and notarizing happen on the maintainer's
# Mac; notarytool reads the keychain profile, so --notarize runs in the
# maintainer's own terminal.
#
# --local signs a build of this folder, compared with nothing, to test it on
# this Mac. It only
# takes X.Y.Z-dev.N versions, which tools/cask/write.sh does not publish.
#
# Output in out/bundle/: HeedGuard.app and HeedGuard-<version>.zip, or
# HeedGuard-<version>-unsigned.zip, with its SHA-256. tools/cask/write.sh puts
# the signed one's in the cask.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

identity="Developer ID Application: Sergio Garcia Mondaray (9DRW3GY233)"
team="9DRW3GY233"
profile="heedguard-notary"
repo="heedguard/heedguard"
version=""
notarize=0
unsigned=0
local_build=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) version="${2:-}"; shift ;;
    --notarize) notarize=1 ;;
    --unsigned) unsigned=1 ;;
    --local) local_build=1 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
usage() { sed -n 's/^#   tools/usage: tools/p' "tools/bundle.sh" >&2; exit 2; }
[[ "$version" =~ ^([0-9]+\.[0-9]+\.[0-9]+)(-[a-z]+\.[0-9]+)?$ ]] || usage
short="${BASH_REMATCH[1]}"
[[ $unsigned == 0 || $((notarize + local_build)) == 0 ]] || usage
if [[ $unsigned == 0 ]]; then
  # A version is either a test of this folder or a release, never both.
  [[ $local_build == 1 && "$version" == *-dev.* || $local_build == 0 && "$version" != *-dev.* ]] || usage
fi

out="out/bundle"
app="$out/HeedGuard.app"

# Leaves the unsigned app of this folder in $app.
build() {
  rm -rf "$out"
  mkdir -p "$out/tmp" "$app/Contents/MacOS" "$app/Contents/Resources" "$app/Contents/Library/LaunchAgents"
  commit="$(git rev-parse HEAD)"

  # Engine: static Go binary from vendor/, no CGO, the version linked in. Not
  # the one Go takes from git: it changes with the tags the clone happens to have.
  for arch in arm64 amd64; do
    CGO_ENABLED=0 GOOS=darwin GOARCH=$arch go build -mod=vendor -trimpath -buildvcs=false \
      -ldflags="-s -w -X github.com/heedguard/heedguard/internal/version.Version=$version -X github.com/heedguard/heedguard/internal/caller.TeamID=$team" \
      -o "$out/tmp/heedguard-$arch" ./cmd/heedguard
  done
  # What the engine links, with its licenses: "About HeedGuard" opens it.
  python3 -I tools/thirdparty.py "$app/Contents/Resources/ThirdPartyLicenses.txt" "$out/tmp/heedguard-arm64" "$out/tmp/heedguard-amd64"
  lipo -create -output "$app/Contents/MacOS/heedguard" "$out/tmp/heedguard-arm64" "$out/tmp/heedguard-amd64"

  # App: SwiftPM release build, both architectures. Reproducible from any
  # folder with the same Xcode, wherever it is installed: the linker leaves out
  # the debug map, which names every object file by its absolute path, and
  # the path of Xcode (tools/ld.sh), and the compiler writes the sources'
  # folder as /heedguard.
  swift build --package-path app -c release --arch arm64 --arch x86_64 --product HeedGuard \
    --scratch-path "$out/tmp/swift" -Xlinker -S -Xswiftc -file-prefix-map -Xswiftc "$PWD=/heedguard" \
    -Xswiftc -Xclang-linker -Xswiftc "--ld-path=$PWD/tools/ld.sh" >/dev/null
  products="$(swift build --package-path app -c release --arch arm64 --arch x86_64 \
    --scratch-path "$out/tmp/swift" --show-bin-path)"
  # The app's executable is HeedGuardApp: on a case-insensitive volume,
  # HeedGuard and the engine's heedguard would be the same file.
  cp "$products/HeedGuard" "$app/Contents/MacOS/HeedGuardApp"
  for b in "$products"/*.bundle; do
    [[ -e "$b" ]] && cp -R "$b" "$app/Contents/Resources/"
  done
  # The macOS that built it, which is not the same everywhere.
  for p in "$app/Contents/Resources/"*.bundle/Contents/Info.plist; do
    plutil -remove BuildMachineOSBuild "$p"
  done
  for bin in HeedGuardApp heedguard; do
    archs="$(lipo -archs "$app/Contents/MacOS/$bin")"
    [[ "$archs" == *arm64* && "$archs" == *x86_64* ]] || { echo "$bin is not universal: $archs" >&2; exit 1; }
    # Captured first: grep -q would close the pipe early and pipefail fail it.
    commands="$(otool -l "$app/Contents/MacOS/$bin")"
    [[ "$commands" != */XcodeDefault.xctoolchain/* ]] || { echo "$bin names the folder of Xcode" >&2; exit 1; }
  done

  # The build number only grows: the count of commits on main, after the ones
  # of the betas, which were built from another repo.
  build="$((1000 + $(git rev-list --count HEAD)))"
  sed -e "s/@VERSION@/$short/" -e "s/@FULL_VERSION@/$version/" app/bundle/Info.plist.in > "$app/Contents/Info.plist"
  plutil -replace CFBundleVersion -string "$build" "$app/Contents/Info.plist"
  cp app/bundle/dev.heedguard.agent.plist "$app/Contents/Library/LaunchAgents/"
  cp app/icon/AppIcon.icns "$app/Contents/Resources/"   # rendered by tools/icon.sh
  for l in app/bundle/*.lproj; do cp -R "$l" "$app/Contents/Resources/"; done
  plutil -lint "$app/Contents/Info.plist" "$app/Contents/Library/LaunchAgents/"*.plist "$app/Contents/Resources/"*.lproj/InfoPlist.strings >/dev/null
  rm -rf "$out/tmp"
}

# Leaves in $app the unsigned app that the release workflow built from the tag,
# once its provenance says so.
download() {
  # The scripts that sign are the ones on main.
  [[ -z "$(git status --porcelain)" ]] || { echo "the working tree has changes" >&2; exit 1; }
  git fetch -q origin main "refs/tags/v$version:refs/tags/v$version"
  [[ "$(git rev-parse HEAD)" == "$(git rev-parse origin/main)" ]] || { echo "not at origin/main" >&2; exit 1; }
  commit="$(git rev-parse "refs/tags/v$version^{commit}")"
  git merge-base --is-ancestor "$commit" origin/main || { echo "v$version is not on main" >&2; exit 1; }

  rm -rf "$out"
  mkdir -p "$out/ci"
  local zip="$out/ci/HeedGuard-$version-unsigned.zip"
  gh release download "v$version" --repo "$repo" --pattern "$(basename "$zip")" --dir "$out/ci"
  gh attestation verify "$zip" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref "refs/tags/v$version" --source-digest "$commit" --deny-self-hosted-runners
  ditto -x -k "$zip" "$out/ci"

  # The same tag, built here from a clean clone, gives the same app. The clone
  # is outside this folder: HeedGuard would find the detection corpus in it, if
  # it watches this one.
  local src
  src="$(mktemp -d)"
  git clone -q --no-checkout . "$src"
  git -C "$src" checkout -q --detach "$commit"
  "$src/tools/bundle.sh" --version "$version" --unsigned
  python3 -I tools/sigdiff.py "$out/ci/HeedGuard.app" "$src/out/bundle/HeedGuard.app" ||
    { echo "CI's build is not the one this Mac makes from v$version: not signed. Is it the same Xcode? $(xcodebuild -version | paste -sd ' ' -). Its build is in $src/out/bundle" >&2; exit 1; }
  rm -rf "$src"
  ditto "$out/ci/HeedGuard.app" "$app"
}

checksum() { (cd "$out" && shasum -a 256 "$1" | tee "$1.sha256"); }

if [[ $unsigned == 1 ]]; then
  build
  # Without extended attributes: unzip would leave them as files of their own.
  ditto -c -k --norsrc --noextattr --keepParent "$app" "$out/HeedGuard-$version-unsigned.zip"
  echo "built $app from $commit, unsigned"
  checksum "HeedGuard-$version-unsigned.zip"
  exit 0
elif [[ $local_build == 1 ]]; then
  build
  mkdir "$out/ci" && ditto "$app" "$out/ci/HeedGuard.app"
else
  download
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
[[ "$(plutil -extract HeedGuardVersion raw "$app/Contents/Info.plist")" == "$version" ]] || { echo "the app reports another version" >&2; exit 1; }
# Signing changed nothing else.
python3 -I tools/sigdiff.py "$app" "$out/ci/HeedGuard.app"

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
echo "signed $zip, built from $commit"
checksum "HeedGuard-$version.zip"
[[ $notarize == 1 ]] || echo "not notarized: run again with --notarize in your terminal before publishing"
