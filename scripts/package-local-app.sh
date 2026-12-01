#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="$ROOT/dist/unbin.app"
INFO="$APP/Contents/Info.plist"
if [[ ! -d "$APP" || ! -f "$INFO" ]]; then
  echo "Build dist/unbin.app first with ./scripts/build-app.sh" >&2
  exit 1
fi

BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$INFO")"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$INFO")"
EXECUTABLE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$INFO")"
SOURCE_REVISION="$(/usr/libexec/PlistBuddy -c 'Print :RevoBuildCommit' "$INFO")"
CURRENT_REVISION="$(cd "$ROOT" && git rev-parse HEAD)"
ARCHS="$(/usr/bin/lipo -archs "$APP/Contents/MacOS/$EXECUTABLE")"
if [[ "$BUNDLE_ID" != "com.revo.reverse" ]]; then
  echo "Unexpected bundle identifier: $BUNDLE_ID" >&2
  exit 1
fi
if [[ " $ARCHS " != *" arm64 "* ]]; then
  echo "The local package must include arm64; found: $ARCHS" >&2
  exit 1
fi
if [[ "$SOURCE_REVISION" != "$CURRENT_REVISION" ]]; then
  echo "App was built from $SOURCE_REVISION, but repository HEAD is $CURRENT_REVISION. Rebuild from a clean commit first." >&2
  exit 1
fi
if [[ -n "$(cd "$ROOT" && git status --porcelain)" ]]; then
  echo "Package only from a clean source checkout." >&2
  exit 1
fi

/usr/bin/codesign --verify --deep --strict --verbose=2 "$APP"
/usr/bin/plutil -lint "$INFO"

ARCH_LABEL="arm64"
if [[ " $ARCHS " == *" x86_64 "* ]]; then ARCH_LABEL="universal"; fi
PACKAGE_NAME="unbin-${VERSION}-local-macos-${ARCH_LABEL}"
OUTPUT="$ROOT/dist/$PACKAGE_NAME.zip"
CHECKSUM="$OUTPUT.sha256"
PACKAGE_TMP="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/unbin-package.XXXXXX")"
trap 'rm -rf "$PACKAGE_TMP"' EXIT

PACKAGE_DIR="$PACKAGE_TMP/$PACKAGE_NAME"
mkdir -p "$PACKAGE_DIR"
/usr/bin/ditto "$APP" "$PACKAGE_DIR/unbin.app"
# ditto assigns the copied Mach-O new timestamps. Normalize both timestamps to
# the source mtime: the source atime changes as tools inspect the app, and ditto
# stores atime in the ZIP extended timestamp extra field.
COPIED_EXECUTABLE="$PACKAGE_DIR/unbin.app/Contents/MacOS/$EXECUTABLE"
/usr/bin/touch -r "$APP/Contents/MacOS/$EXECUTABLE" "$COPIED_EXECUTABLE"
EXECUTABLE_MTIME="$(/usr/bin/stat -f '%Sm' -t '%Y%m%d%H%M.%S' "$COPIED_EXECUTABLE")"
/usr/bin/touch -a -t "$EXECUTABLE_MTIME" "$COPIED_EXECUTABLE"
cat > "$PACKAGE_DIR/INSTALL.txt" <<EOF
unbin $VERSION · macOS $ARCH_LABEL local package

Install
1. Unzip this archive.
2. Move unbin.app to /Applications or ~/Applications.
3. Open unbin.app.

Requirements: Apple Silicon Mac with macOS 14 or later.
Ghidra 12.2 and OpenJDK 25 are required for the Standard static decompilation route.
Local Z3 5.3.3 is used for bounded constraint solving. These tools are not included.
Projects and settings remain in the existing unbin application support and Keychain locations.

This locally signed development package was built from source revision $SOURCE_REVISION.
It is ad-hoc signed and is not notarized for public distribution.
EOF
# Keep newly written packaging metadata stable across repeated packaging of the same app bundle.
/usr/bin/touch -r "$INFO" "$PACKAGE_DIR/INSTALL.txt"
/usr/bin/touch -r "$APP" "$PACKAGE_DIR"

ARCHIVE_TMP="$PACKAGE_TMP/$PACKAGE_NAME.zip"
/usr/bin/ditto -c -k --keepParent "$PACKAGE_DIR" "$ARCHIVE_TMP"
/usr/bin/unzip -tq "$ARCHIVE_TMP"

VERIFY_DIR="$PACKAGE_TMP/verify"
mkdir -p "$VERIFY_DIR"
/usr/bin/ditto -x -k "$ARCHIVE_TMP" "$VERIFY_DIR"
EXTRACTED_APP="$VERIFY_DIR/$PACKAGE_NAME/unbin.app"
/usr/bin/codesign --verify --deep --strict --verbose=2 "$EXTRACTED_APP"
/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$EXTRACTED_APP/Contents/Info.plist" | /usr/bin/grep -Fx "$BUNDLE_ID" >/dev/null
/usr/bin/lipo -archs "$EXTRACTED_APP/Contents/MacOS/$EXECUTABLE" | /usr/bin/grep -Eq '(^| )arm64( |$)'

CHECKSUM_TMP="$PACKAGE_TMP/$PACKAGE_NAME.zip.sha256"
/usr/bin/shasum -a 256 "$ARCHIVE_TMP" | /usr/bin/awk -v name="$PACKAGE_NAME.zip" '{print $1 "  " name}' > "$CHECKSUM_TMP"
/bin/mv -f "$ARCHIVE_TMP" "$OUTPUT"
/bin/mv -f "$CHECKSUM_TMP" "$CHECKSUM"
echo "$OUTPUT"
cat "$CHECKSUM"
