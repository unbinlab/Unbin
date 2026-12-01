#!/bin/bash
set -euo pipefail
umask 022
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Defense in depth: even direct invocation of this implementation must not
# build while the registered release-packaging action is blocked. This second
# check does not replace the atomic public gate in scripts/build-app.sh.
python3 "$ROOT/scripts/self_check_gate.py" check release-packaging
read_source_fingerprint() {
  python3 - "$ROOT" <<'PY_FINGERPRINT'
import runpy,sys
from pathlib import Path
root=Path(sys.argv[1])
print(runpy.run_path(str(root/'scripts/self_check_gate.py'),
                     run_name='release_build_fingerprint')['source_fingerprint']())
PY_FINGERPRINT
}
BUILD_SOURCE_FINGERPRINT="$(read_source_fingerprint)"
APP="${REVO_BUILD_OUTPUT_APP:-$ROOT/dist/unbin.app}"
STAGING="$(dirname "$APP")/.revo-reverse-build-$$.app"
BUILD_REVISION="$(git -C "$ROOT" rev-parse HEAD)"
if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
  BUILD_DIRTY="true"
  BUILD_COMMIT="${BUILD_REVISION}-dirty"
else
  BUILD_DIRTY="false"
  BUILD_COMMIT="$BUILD_REVISION"
fi
BUILD_TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
BUILD_ARCH="$(uname -m)"
cd "$ROOT"
swift build -c release
mkdir -p "$STAGING/Contents/MacOS" "$STAGING/Contents/Resources"
cp "$ROOT/.build/release/RevoReverse" "$STAGING/Contents/MacOS/RevoReverse"
strip -S -x "$STAGING/Contents/MacOS/RevoReverse"
mkdir -p "$STAGING/Contents/Resources/GhidraScripts"
cp "$ROOT/adapters/ghidra/DisableSwiftDemangler.java" "$STAGING/Contents/Resources/GhidraScripts/DisableSwiftDemangler.java"
cp "$ROOT/adapters/ghidra/ExportProgram.java" "$STAGING/Contents/Resources/GhidraScripts/ExportProgram.java"
cp "$ROOT/adapters/ghidra/ImportAnnotations.java" "$STAGING/Contents/Resources/GhidraScripts/ImportAnnotations.java"
cp "$ROOT/adapters/ghidra/TraceDynamicSlice.java" "$STAGING/Contents/Resources/GhidraScripts/TraceDynamicSlice.java"
cp "$ROOT/LICENSE" "$STAGING/Contents/Resources/LICENSE"
cp "$ROOT/NOTICE" "$STAGING/Contents/Resources/NOTICE"
mkdir -p "$STAGING/Contents/Resources/Frida"
cp "$ROOT/adapters/frida/collect_blocks.py" "$STAGING/Contents/Resources/Frida/collect_blocks.py"
cp "$ROOT/adapters/frida/collect_native_dependencies.py" "$STAGING/Contents/Resources/Frida/collect_native_dependencies.py"
cp "$ROOT/adapters/frida/frida_cache_scope.py" "$STAGING/Contents/Resources/Frida/frida_cache_scope.py"
cp "$ROOT/adapters/frida/frida_process_guard.py" "$STAGING/Contents/Resources/Frida/frida_process_guard.py"
mkdir -p "$STAGING/Contents/Resources/Skills"
cp -R "$ROOT/skills/." "$STAGING/Contents/Resources/Skills/"
mkdir -p "$STAGING/Contents/Resources/Documentation"
cp "$ROOT/docs/Install.md" "$STAGING/Contents/Resources/Documentation/Install.md"
cp "$ROOT/docs/ReleaseScopeAndBoundaries.md" "$STAGING/Contents/Resources/Documentation/ReleaseScopeAndBoundaries.md"
cp "$ROOT/docs/DependencyLicenses.md" "$STAGING/Contents/Resources/Documentation/DependencyLicenses.md"
cp "$ROOT/docs/ThirdPartyNotices.md" "$STAGING/Contents/Resources/Documentation/ThirdPartyNotices.md"
cp "$ROOT/docs/AIProviders.md" "$STAGING/Contents/Resources/Documentation/AIProviders.md"
cp "$ROOT/docs/ProjectLicenseOptions.md" "$STAGING/Contents/Resources/Documentation/ProjectLicenseOptions.md"
if [ ! -f "$ROOT/Resources/AppIcon.icns" ]; then
  echo "Missing app icon: $ROOT/Resources/AppIcon.icns" >&2
  exit 1
fi
cp "$ROOT/Resources/AppIcon.icns" "$STAGING/Contents/Resources/AppIcon.icns"
cat > "$STAGING/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Unbin</string>
<key>CFBundleDisplayName</key><string>Unbin</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleLocalizations</key><array><string>en</string><string>zh-Hans</string></array>
<key>CFBundleIdentifier</key><string>com.revo.reverse</string>
<key>CFBundleExecutable</key><string>RevoReverse</string>
<key>CFBundleIconFile</key><string>AppIcon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>RevoBuildCommit</key><string>$BUILD_COMMIT</string>
<key>RevoBuildDirty</key><$BUILD_DIRTY/>
<key>RevoBuildTimestamp</key><string>$BUILD_TIMESTAMP</string>
<key>RevoBuildArch</key><string>$BUILD_ARCH</string>
<key>RevoSourceFingerprint</key><string>$BUILD_SOURCE_FINGERPRINT</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSHumanReadableCopyright</key><string>Copyright © 2026 unbin</string>
<key>NSPrincipalClass</key><string>NSApplication</string>
</dict></plist>
PLIST
# Normalize bundle permissions for multi-user /Applications compatibility
# (preventing 0700/0600 modes when built under restrictive umasks like 0077).
find "$STAGING" -type d -exec chmod 0755 {} +
find "$STAGING" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGING/Contents/MacOS/RevoReverse"
codesign --force --deep --sign - "$STAGING"
if [ -d "$STAGING/Contents/_CodeSignature" ]; then
  chmod 0755 "$STAGING/Contents/_CodeSignature"
  find "$STAGING/Contents/_CodeSignature" -type f -exec chmod 0644 {} +
fi
codesign --verify --deep --strict "$STAGING"
if [ "$(read_source_fingerprint)" != "$BUILD_SOURCE_FINGERPRINT" ]; then
  echo "CHECK_FAILED:源码在 Release 构建期间改变，拒绝替换发布包。" >&2
  exit 74
fi
if [ -e "$APP" ]; then
  BACKUP="$APP.previous-$(date +%Y%m%d%H%M%S)"
  mv "$APP" "$BACKUP"
  echo "Preserved previous app at $BACKUP"
fi
mv "$STAGING" "$APP"
echo "$APP"
