#!/bin/bash
set -euo pipefail
umask 022

# Reproducible Ad Hoc ZIP packager for dist/unbin.app.
# Works in both clean and dirty worktrees by binding strictly to
# RevoSourceFingerprint in Info.plist against scripts/self_check_gate.py.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="${REVO_BUILD_OUTPUT_APP:-$ROOT/dist/unbin.app}"
INFO="$APP/Contents/Info.plist"

if [[ ! -d "$APP" || ! -f "$INFO" ]]; then
  echo "Build dist/unbin.app first with ./scripts/build-app.sh" >&2
  exit 1
fi

read_source_fingerprint() {
  python3 - "$ROOT" <<'PY_FINGERPRINT'
import runpy, sys
from pathlib import Path
root = Path(sys.argv[1])
print(runpy.run_path(str(root / "scripts/self_check_gate.py"),
                     run_name="adhoc_zip_fingerprint")["source_fingerprint"]())
PY_FINGERPRINT
}

BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$INFO")"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$INFO")"
EXECUTABLE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$INFO")"
APP_FINGERPRINT="$(/usr/libexec/PlistBuddy -c 'Print :RevoSourceFingerprint' "$INFO")"
CURRENT_FINGERPRINT="$(read_source_fingerprint)"
ARCHS="$(/usr/bin/lipo -archs "$APP/Contents/MacOS/$EXECUTABLE")"

if [[ "$BUNDLE_ID" != "com.revo.reverse" ]]; then
  echo "Unexpected bundle identifier: $BUNDLE_ID" >&2
  exit 1
fi
if [[ " $ARCHS " != *" arm64 "* ]]; then
  echo "The Ad Hoc package must include arm64; found: $ARCHS" >&2
  exit 1
fi
if [[ "$APP_FINGERPRINT" != "$CURRENT_FINGERPRINT" ]]; then
  echo "App RevoSourceFingerprint ($APP_FINGERPRINT) does not match current source ($CURRENT_FINGERPRINT). Rebuild with ./scripts/build-app.sh first." >&2
  exit 1
fi

/usr/bin/plutil -lint "$INFO" >/dev/null
/usr/bin/codesign --verify --deep --strict --verbose=2 "$APP"
CODESIGN_INFO="$(/usr/bin/codesign -dv --verbose=2 "$APP" 2>&1)"
if ! printf '%s\n' "$CODESIGN_INFO" | /usr/bin/grep -q "Signature=adhoc"; then
  echo "Expected Signature=adhoc on $APP" >&2
  exit 1
fi

# Verify bundled Gatekeeper & third-party notices are present inside the signed bundle.
for doc in Install.md ReleaseScopeAndBoundaries.md DependencyLicenses.md ThirdPartyNotices.md AIProviders.md ProjectLicenseOptions.md; do
  if [[ ! -f "$APP/Contents/Resources/Documentation/$doc" ]]; then
    echo "Missing bundled documentation inside signed app: Contents/Resources/Documentation/$doc" >&2
    exit 1
  fi
done
if [[ -f "$ROOT/benchmarks/check_bundled_resources_privacy.py" ]]; then
  python3 "$ROOT/benchmarks/check_bundled_resources_privacy.py" >/dev/null
fi

PACKAGE_NAME="Unbin-${VERSION}-arm64-adhoc"
OUTPUT="${REVO_ADHOC_ZIP_OUTPUT:-$ROOT/dist/$PACKAGE_NAME.zip}"
CHECKSUM="$OUTPUT.sha256"

PACKAGE_TMP="$(/usr/bin/mktemp -d "${TMPDIR:-/tmp}/unbin-adhoc-zip.XXXXXX")"
trap 'rm -rf "$PACKAGE_TMP"' EXIT

STAGED_APP="$PACKAGE_TMP/unbin.app"
/usr/bin/ditto --norsrc "$APP" "$STAGED_APP"

# Verify multi-user /Applications permissions on staged bundle (no 0700/0600).
python3 - "$STAGED_APP" "$EXECUTABLE" <<'PY_PERM_CHECK'
import os, stat, sys
from pathlib import Path

app = Path(sys.argv[1])
exe_rel = Path("Contents/MacOS") / sys.argv[2]
bad = []
for p in [app] + sorted(app.rglob("*")):
    if p.is_symlink():
        continue
    mode = stat.S_IMODE(p.lstat().st_mode)
    if p.is_dir():
        if (mode & 0o555) != 0o555:
            bad.append(f"{p.relative_to(app) if p != app else '.'}: dir mode {oct(mode)} (expected >= 0o755)")
    elif p.relative_to(app) == exe_rel:
        if (mode & 0o555) != 0o555:
            bad.append(f"{exe_rel}: exe mode {oct(mode)} (expected 0o755)")
    else:
        if (mode & 0o444) != 0o444:
            bad.append(f"{p.relative_to(app)}: file mode {oct(mode)} (expected 0o644)")
if bad:
    print("FAIL: non-multi-user permissions in staged app:", file=sys.stderr)
    for item in bad[:20]:
        print("  -", item, file=sys.stderr)
    sys.exit(1)
PY_PERM_CHECK

# Normalize mtime/atime across staged files to Info.plist mtime for reproducible ZIP output.
INFO_MTIME="$(/usr/bin/stat -f '%Sm' -t '%Y%m%d%H%M.%S' "$INFO")"
/usr/bin/find "$STAGED_APP" -exec /usr/bin/touch -h -t "$INFO_MTIME" {} +

ARCHIVE_TMP="$PACKAGE_TMP/$PACKAGE_NAME.zip"
/usr/bin/ditto -c -k --norsrc --keepParent "$STAGED_APP" "$ARCHIVE_TMP"
/usr/bin/unzip -tq "$ARCHIVE_TMP"

VERIFY_DIR="$PACKAGE_TMP/verify"
mkdir -p "$VERIFY_DIR"
/usr/bin/ditto -x -k "$ARCHIVE_TMP" "$VERIFY_DIR"
EXTRACTED_APP="$VERIFY_DIR/unbin.app"
/usr/bin/codesign --verify --deep --strict --verbose=2 "$EXTRACTED_APP"
/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$EXTRACTED_APP/Contents/Info.plist" | /usr/bin/grep -Fx "$BUNDLE_ID" >/dev/null
/usr/libexec/PlistBuddy -c 'Print :RevoSourceFingerprint' "$EXTRACTED_APP/Contents/Info.plist" | /usr/bin/grep -Fx "$CURRENT_FINGERPRINT" >/dev/null
/usr/bin/lipo -archs "$EXTRACTED_APP/Contents/MacOS/$EXECUTABLE" | /usr/bin/grep -Eq '(^| )arm64( |$)'

CHECKSUM_TMP="$PACKAGE_TMP/$PACKAGE_NAME.zip.sha256"
/usr/bin/shasum -a 256 "$ARCHIVE_TMP" | /usr/bin/awk -v name="$(basename "$OUTPUT")" '{print $1 "  " name}' > "$CHECKSUM_TMP"

mkdir -p "$(dirname "$OUTPUT")"
/bin/mv -f "$ARCHIVE_TMP" "$OUTPUT"
/bin/mv -f "$CHECKSUM_TMP" "$CHECKSUM"
echo "$OUTPUT"
cat "$CHECKSUM"
