#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SVG="${1:-$ROOT/Resources/AppIcon.svg}"
ICNS_OUT="$ROOT/Resources/AppIcon.icns"
RENDERS_DIR="$ROOT/artifacts/icon-design/renders"
RSVG="/opt/homebrew/bin/rsvg-convert"

if [ ! -f "$SVG" ]; then
  echo "Missing SVG source: $SVG" >&2
  exit 1
fi
if [ ! -x "$RSVG" ]; then
  echo "Missing rsvg-convert at $RSVG" >&2
  exit 1
fi

mkdir -p "$ROOT/Resources" "$RENDERS_DIR"
WORK_TMP="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/unbin-icon-build.XXXXXX")"
trap 'rm -rf "$WORK_TMP"' EXIT

ICONSET="$WORK_TMP/AppIcon.iconset"
mkdir -p "$ICONSET"

render_iconset_entry() {
  local px="$1"
  local filename="$2"
  "$RSVG" -w "$px" -h "$px" "$SVG" -o "$ICONSET/$filename"
}

render_iconset_entry 16   "icon_16x16.png"
render_iconset_entry 32   "icon_16x16@2x.png"
render_iconset_entry 32   "icon_32x32.png"
render_iconset_entry 64   "icon_32x32@2x.png"
render_iconset_entry 128  "icon_128x128.png"
render_iconset_entry 256  "icon_128x128@2x.png"
render_iconset_entry 256  "icon_256x256.png"
render_iconset_entry 512  "icon_256x256@2x.png"
render_iconset_entry 512  "icon_512x512.png"
render_iconset_entry 1024 "icon_512x512@2x.png"

/usr/bin/iconutil -c icns "$ICONSET" -o "$ICNS_OUT"

# Round-trip verify .icns contains all 10 valid icon resolutions
ROUNDTRIP="$WORK_TMP/roundtrip.iconset"
/usr/bin/iconutil -c iconset "$ICNS_OUT" -o "$ROUNDTRIP"
for expected in \
  "icon_16x16.png:16" \
  "icon_16x16@2x.png:32" \
  "icon_32x32.png:32" \
  "icon_32x32@2x.png:64" \
  "icon_128x128.png:128" \
  "icon_128x128@2x.png:256" \
  "icon_256x256.png:256" \
  "icon_256x256@2x.png:512" \
  "icon_512x512.png:512" \
  "icon_512x512@2x.png:1024"; do
  fname="${expected%%:*}"
  dim="${expected##*:}"
  fpath="$ROUNDTRIP/$fname"
  if [ ! -s "$fpath" ]; then
    echo "Round-trip missing or empty entry: $fname" >&2
    exit 1
  fi
  pw="$(/usr/bin/sips -g pixelWidth "$fpath" 2>/dev/null | awk '/pixelWidth/{print $2}')"
  ph="$(/usr/bin/sips -g pixelHeight "$fpath" 2>/dev/null | awk '/pixelHeight/{print $2}')"
  if [ "$pw" != "$dim" ] || [ "$ph" != "$dim" ]; then
    echo "Dimension mismatch for $fname: ${pw}x${ph} (expected ${dim}x${dim})" >&2
    exit 1
  fi
done

# Canonical standalone size renders
cp "$ICONSET/icon_512x512@2x.png" "$RENDERS_DIR/final-1024.png"
cp "$ICONSET/icon_128x128.png"    "$RENDERS_DIR/final-128.png"
cp "$ICONSET/icon_32x32.png"      "$RENDERS_DIR/final-32.png"
"$RSVG" -w 256 -h 256 "$SVG" -o "$WORK_TMP/final-256.png"
"$RSVG" -w 64  -h 64  "$SVG" -o "$WORK_TMP/final-64.png"

# Headless CoreGraphics + ImageIO compositing (zero AppKit / WindowServer usage)
cat > "$WORK_TMP/compose_verify.swift" <<'SWIFT'
import Foundation
import CoreGraphics
import ImageIO
import UniformTypeIdentifiers

func loadPNG(_ path: String) -> CGImage {
    guard let src = CGImageSourceCreateWithURL(URL(fileURLWithPath: path) as CFURL, nil),
          let img = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
        fatalError("Failed to load PNG: \(path)")
    }
    return img
}

func savePNG(_ image: CGImage, to path: String) {
    let url = URL(fileURLWithPath: path) as CFURL
    guard let dest = CGImageDestinationCreateWithURL(url, UTType.png.identifier as CFString, 1, nil) else {
        fatalError("Failed to create PNG destination: \(path)")
    }
    CGImageDestinationAddImage(dest, image, nil)
    if !CGImageDestinationFinalize(dest) {
        fatalError("Failed to write PNG: \(path)")
    }
}

func makeContext(width: Int, height: Int) -> CGContext {
    let cs = CGColorSpaceCreateDeviceRGB()
    return CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: width * 4,
        space: cs,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!
}

func makeSilhouette(_ img: CGImage, fg: (UInt8, UInt8, UInt8), bg: (UInt8, UInt8, UInt8)) -> CGImage {
    let w = img.width
    let h = img.height
    var raw = [UInt8](repeating: 0, count: w * h * 4)
    let cs = CGColorSpaceCreateDeviceRGB()
    let ctx = CGContext(
        data: &raw,
        width: w,
        height: h,
        bitsPerComponent: 8,
        bytesPerRow: w * 4,
        space: cs,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!
    ctx.draw(img, in: CGRect(x: 0, y: 0, width: w, height: h))
    for i in stride(from: 0, to: raw.count, by: 4) {
        if raw[i + 3] > 64 {
            raw[i] = fg.0; raw[i + 1] = fg.1; raw[i + 2] = fg.2; raw[i + 3] = 255
        } else {
            raw[i] = bg.0; raw[i + 1] = bg.1; raw[i + 2] = bg.2; raw[i + 3] = 255
        }
    }
    return ctx.makeImage()!
}

func roundedRectPath(_ rect: CGRect, radius: CGFloat) -> CGPath {
    CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
}

func drawClippedIcon(ctx: CGContext, icon: CGImage, rect: CGRect, bg: (CGFloat, CGFloat, CGFloat), circle: Bool) {
    ctx.saveGState()
    if circle {
        ctx.addEllipse(in: rect)
    } else {
        ctx.addPath(roundedRectPath(rect, radius: rect.width * 0.16))
    }
    ctx.clip()
    ctx.setFillColor(red: bg.0, green: bg.1, blue: bg.2, alpha: 1.0)
    ctx.fill(rect)
    let pad = rect.width * 0.08
    ctx.draw(icon, in: rect.insetBy(dx: pad, dy: pad))
    ctx.restoreGState()
}

let args = CommandLine.arguments
let p1024 = args[1]
let p256  = args[2]
let p128  = args[3]
let p64   = args[4]
let p32   = args[5]
let outDir = args[6]

let img1024 = loadPNG(p1024)
let img256  = loadPNG(p256)
let img128  = loadPNG(p128)
let img64   = loadPNG(p64)
let img32   = loadPNG(p32)

// 1. B&W Silhouette sheet (720x380): black-on-white + white-on-dark
do {
    let ctx = makeContext(width: 720, height: 380)
    ctx.setFillColor(red: 0.93, green: 0.94, blue: 0.95, alpha: 1.0)
    ctx.fill(CGRect(x: 0, y: 0, width: 720, height: 380))
    let bwLight = makeSilhouette(img256, fg: (12, 14, 16), bg: (255, 255, 255))
    let bwDark  = makeSilhouette(img256, fg: (246, 247, 248), bg: (22, 24, 26))
    ctx.draw(bwLight, in: CGRect(x: 40, y: 62, width: 256, height: 256))
    ctx.draw(bwDark,  in: CGRect(x: 340, y: 62, width: 256, height: 256))
    let bwSmall = makeSilhouette(img64, fg: (12, 14, 16), bg: (255, 255, 255))
    ctx.draw(bwSmall, in: CGRect(x: 624, y: 158, width: 64, height: 64))
    savePNG(ctx.makeImage()!, to: "\(outDir)/final-bw-silhouette.png")
}

// 2. Light & Dark background sheet (760x420)
do {
    let ctx = makeContext(width: 760, height: 420)
    ctx.setFillColor(red: 0.965, green: 0.969, blue: 0.973, alpha: 1.0) // #F6F7F8
    ctx.fill(CGRect(x: 0, y: 0, width: 380, height: 420))
    ctx.setFillColor(red: 0.086, green: 0.094, blue: 0.102, alpha: 1.0) // #16181A
    ctx.fill(CGRect(x: 380, y: 0, width: 380, height: 420))

    ctx.draw(img256, in: CGRect(x: 42, y: 124, width: 256, height: 256))
    ctx.draw(img64,  in: CGRect(x: 138, y: 34, width: 64, height: 64))

    ctx.draw(img256, in: CGRect(x: 422, y: 124, width: 256, height: 256))
    ctx.draw(img64,  in: CGRect(x: 518, y: 34, width: 64, height: 64))
    savePNG(ctx.makeImage()!, to: "\(outDir)/final-light-dark.png")
}

// 3. GitHub Avatar crops (820x420): Circle (light/dark) + Rounded-Square (light/dark) at 256 + 64
do {
    let ctx = makeContext(width: 820, height: 420)
    ctx.setFillColor(red: 0.91, green: 0.92, blue: 0.94, alpha: 1.0)
    ctx.fill(CGRect(x: 0, y: 0, width: 820, height: 420))

    // Row of 220x220 + 64x64 crops
    drawClippedIcon(ctx: ctx, icon: img256, rect: CGRect(x: 32,  y: 150, width: 200, height: 200), bg: (0.965, 0.969, 0.973), circle: true)
    drawClippedIcon(ctx: ctx, icon: img256, rect: CGRect(x: 252, y: 150, width: 200, height: 200), bg: (0.086, 0.094, 0.102), circle: true)
    drawClippedIcon(ctx: ctx, icon: img256, rect: CGRect(x: 472, y: 150, width: 156, height: 156), bg: (0.965, 0.969, 0.973), circle: false)
    drawClippedIcon(ctx: ctx, icon: img256, rect: CGRect(x: 642, y: 150, width: 156, height: 156), bg: (0.086, 0.094, 0.102), circle: false)

    // 64x64 avatar row below
    drawClippedIcon(ctx: ctx, icon: img64, rect: CGRect(x: 100, y: 48, width: 64, height: 64), bg: (0.965, 0.969, 0.973), circle: true)
    drawClippedIcon(ctx: ctx, icon: img64, rect: CGRect(x: 320, y: 48, width: 64, height: 64), bg: (0.086, 0.094, 0.102), circle: true)
    drawClippedIcon(ctx: ctx, icon: img64, rect: CGRect(x: 518, y: 48, width: 64, height: 64), bg: (0.965, 0.969, 0.973), circle: false)
    drawClippedIcon(ctx: ctx, icon: img64, rect: CGRect(x: 688, y: 48, width: 64, height: 64), bg: (0.086, 0.094, 0.102), circle: false)

    savePNG(ctx.makeImage()!, to: "\(outDir)/final-github-avatar.png")
}

// 4. Combined Acceptance Contact Sheet (1280x880)
do {
    let W = 1280, H = 880
    let ctx = makeContext(width: W, height: H)
    ctx.setFillColor(red: 0.935, green: 0.942, blue: 0.952, alpha: 1.0)
    ctx.fill(CGRect(x: 0, y: 0, width: W, height: H))

    // Top-left hero: 1024 source shown in 420x420 light tile
    ctx.setFillColor(red: 0.985, green: 0.987, blue: 0.990, alpha: 1.0)
    ctx.fill(CGRect(x: 36, y: H - 456, width: 420, height: 420))
    ctx.draw(img1024, in: CGRect(x: 46, y: H - 446, width: 400, height: 400))

    // Top-middle: Dark Dock/UI tile 420x420
    ctx.setFillColor(red: 0.086, green: 0.094, blue: 0.102, alpha: 1.0)
    ctx.fill(CGRect(x: 476, y: H - 456, width: 420, height: 420))
    ctx.draw(img1024, in: CGRect(x: 486, y: H - 446, width: 400, height: 400))

    // Top-right column: 128x128 + 32x32 + 4x NN upscaled 32x32
    ctx.setFillColor(red: 0.985, green: 0.987, blue: 0.990, alpha: 1.0)
    ctx.fill(CGRect(x: 916, y: H - 456, width: 328, height: 420))
    ctx.draw(img128, in: CGRect(x: 940, y: H - 196, width: 128, height: 128))
    ctx.draw(img32,  in: CGRect(x: 1120, y: H - 148, width: 32, height: 32))
    ctx.saveGState()
    ctx.interpolationQuality = .none
    ctx.draw(img32, in: CGRect(x: 1016, y: H - 396, width: 128, height: 128))
    ctx.restoreGState()

    // Bottom row: B&W silhouettes + GitHub circle/rounded-square avatars
    let bwLight = makeSilhouette(img256, fg: (12, 14, 16), bg: (255, 255, 255))
    let bwDark  = makeSilhouette(img256, fg: (246, 247, 248), bg: (22, 24, 26))
    ctx.draw(bwLight, in: CGRect(x: 36,  y: 44, width: 260, height: 260))
    ctx.draw(bwDark,  in: CGRect(x: 316, y: 44, width: 260, height: 260))

    drawClippedIcon(ctx: ctx, icon: img256, rect: CGRect(x: 616,  y: 84, width: 180, height: 180), bg: (0.965, 0.969, 0.973), circle: true)
    drawClippedIcon(ctx: ctx, icon: img256, rect: CGRect(x: 820,  y: 84, width: 180, height: 180), bg: (0.086, 0.094, 0.102), circle: true)
    drawClippedIcon(ctx: ctx, icon: img256, rect: CGRect(x: 1030, y: 84, width: 180, height: 180), bg: (0.086, 0.094, 0.102), circle: false)

    savePNG(ctx.makeImage()!, to: "\(outDir)/final-contact-sheet.png")
}
SWIFT

swift "$WORK_TMP/compose_verify.swift" \
  "$RENDERS_DIR/final-1024.png" \
  "$WORK_TMP/final-256.png" \
  "$RENDERS_DIR/final-128.png" \
  "$WORK_TMP/final-64.png" \
  "$RENDERS_DIR/final-32.png" \
  "$RENDERS_DIR"

echo "Generated $ICNS_OUT and verification renders in $RENDERS_DIR"
