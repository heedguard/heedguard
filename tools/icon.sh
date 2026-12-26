#!/usr/bin/env bash
# Renders app/icon/AppIcon.icns from its SVG source, with
# macOS tools only. Run it after editing the SVG and commit the result:
# tools/bundle.sh copies the .icns as it is in the repo.
#
#   tools/icon.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
set="$tmp/AppIcon.iconset"
mkdir "$set"
cat > "$tmp/render.swift" <<'SWIFT'
import AppKit
let args = CommandLine.arguments
let size = Int(args[2])!
guard let image = NSImage(contentsOfFile: args[1]),
  let rep = NSBitmapImageRep(
    bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8,
    samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
    bytesPerRow: 0, bitsPerPixel: 0)?.retagging(with: .sRGB)
else { fatalError("cannot read \(args[1])") }
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
image.draw(in: NSRect(x: 0, y: 0, width: size, height: size))
try rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: args[3]))
SWIFT
swiftc -o "$tmp/render" "$tmp/render.swift"
# No 16 or 32 pt images: macOS 27 does not recognize the tile in them and
# puts the icon inside a grey one. Without them it scales the 128 pt image.
for pt in 128 256 512; do
  "$tmp/render" app/icon/AppIcon.svg "$pt" "$set/icon_${pt}x${pt}.png"
  "$tmp/render" app/icon/AppIcon.svg $((pt * 2)) "$set/icon_${pt}x${pt}@2x.png"
done
iconutil -c icns -o app/icon/AppIcon.icns "$set"
echo "app/icon/AppIcon.icns"
