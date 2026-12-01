#!/usr/bin/env bash
set -euo pipefail

# Non-destructive helper for preparing a clean-history orphan release repository/branch
# so public GitHub pushes have zero local developer paths/history and produce
# RevoBuildDirty=false in dist/unbin.app/Contents/Info.plist.
#
# By default this script runs in DRY-RUN mode and NEVER modifies the live dirty worktree.
# To actually populate a separate clean export directory, pass:
#   ./scripts/prepare_clean_release_branch.sh --execute /path/to/clean-export-dir \
#     [--author-name "Unbin Maintainers"] [--author-email "maintainers@unbin.invalid"]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="dry-run"
TARGET_DIR=""
AUTHOR_NAME="${UNBIN_RELEASE_AUTHOR_NAME:-Unbin Maintainers}"
AUTHOR_EMAIL="${UNBIN_RELEASE_AUTHOR_EMAIL:-maintainers@unbin.invalid}"
BRANCH_NAME="${UNBIN_RELEASE_BRANCH:-release/v0.1.0-alpha.1}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --execute)
      MODE="execute"
      TARGET_DIR="${2:-}"
      shift 2
      ;;
    --author-name)
      AUTHOR_NAME="${2:-}"
      shift 2
      ;;
    --author-email)
      AUTHOR_EMAIL="${2:-}"
      shift 2
      ;;
    --branch)
      BRANCH_NAME="${2:-}"
      shift 2
      ;;
    -h|--help)
      sed -n '1,20p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

ALLOW_ITEMS=(
  "Package.swift"
  "README.md"
  "LICENSE"
  "NOTICE"
  "SECURITY.md"
  ".github"
  "Sources"
  "Tests"
  "adapters"
  "skills"
  "sdk"
  "Resources"
  "scripts"
  "docs/AIProviders.md"
  "docs/Acceptance.md"
  "docs/Architecture.md"
  "docs/AutomatedReleaseCandidateSpec.md"
  "docs/DependencyLicenses.md"
  "docs/GitHub_Alpha_Preview_Release_Notes_v0.1.0-alpha.1.md"
  "docs/Install.md"
  "docs/PluginSDKGuide.md"
  "docs/ProjectLicenseOptions.md"
  "docs/ReleaseScopeAndBoundaries.md"
  "docs/ThirdPartyNotices.md"
  "docs/WalkthroughCases.md"
  "docs/examples"
  "docs/self-check-gates.json"
  "benchmarks/check_bundled_resources_privacy.py"
  "benchmarks/blind-suite"
)

if [[ "$MODE" == "dry-run" ]]; then
  echo "DRY-RUN: Live dirty worktree at $ROOT will NOT be modified."
  echo "Clean-history orphan release export plan (branch=$BRANCH_NAME, author=$AUTHOR_NAME <$AUTHOR_EMAIL>):"
  printf '  - %s\n' "${ALLOW_ITEMS[@]}"
  echo ""
  echo "To materialize an isolated clean-commit repository without touching $ROOT:"
  echo "  $0 --execute /path/to/clean-unbin-export"
  echo "Then inside /path/to/clean-unbin-export:"
  echo "  ./scripts/build-app.sh && ./scripts/package-adhoc-zip.sh && python3 scripts/generate_sbom.py"
  echo "  python3 -B benchmarks/check_bundled_resources_privacy.py --zip dist/Unbin-0.1.0-arm64-adhoc.zip"
  exit 0
fi

if [[ -z "$TARGET_DIR" ]]; then
  echo "Error: --execute requires a non-empty target directory path." >&2
  exit 2
fi
if [[ -e "$TARGET_DIR" ]]; then
  echo "Error: Target directory already exists (refusing to overwrite): $TARGET_DIR" >&2
  exit 2
fi

mkdir -p "$TARGET_DIR"
for item in "${ALLOW_ITEMS[@]}"; do
  if [[ -e "$ROOT/$item" ]]; then
    mkdir -p "$TARGET_DIR/$(dirname "$item")"
    cp -R "$ROOT/$item" "$TARGET_DIR/$item"
  fi
done

find "$TARGET_DIR" \( -name "__pycache__" -o -name "*.pyc" -o -name ".DS_Store" \) -prune -exec rm -rf {} +

if [[ -f "$TARGET_DIR/docs/self-check-gates.json" ]]; then
  python3 - "$TARGET_DIR/docs/self-check-gates.json" "$ROOT" <<'PY'
import os
import pathlib
import sys

gates_path = pathlib.Path(sys.argv[1])
root_arg = sys.argv[2].rstrip("/")
prefixes = {
    root_arg + "/",
    os.path.realpath(root_arg).rstrip("/") + "/",
}
text = gates_path.read_text(encoding="utf-8")
for prefix in prefixes:
    text = text.replace(prefix, "")
gates_path.write_text(text, encoding="utf-8")
PY
fi

git -C "$TARGET_DIR" init -b "$BRANCH_NAME" >/dev/null
git -C "$TARGET_DIR" config user.name "$AUTHOR_NAME"
git -C "$TARGET_DIR" config user.email "$AUTHOR_EMAIL"
git -C "$TARGET_DIR" add -A
git -C "$TARGET_DIR" commit -m "Release v0.1.0-alpha.1 (Apache-2.0 clean-history snapshot)" >/dev/null

DIRTY_COUNT="$(git -C "$TARGET_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "Created clean orphan repository at $TARGET_DIR (branch=$BRANCH_NAME, dirty_entries=$DIRTY_COUNT)"
echo "Next steps inside $TARGET_DIR (remember AGENTS.md gate sync before build-app.sh):"
echo "  1. Sync required gates via python3 scripts/self_check_gate.py run --record-gate ..."
echo "  2. ./scripts/build-app.sh && ./scripts/package-adhoc-zip.sh && python3 scripts/generate_sbom.py"
echo "  3. Confirm RevoBuildDirty=false via /usr/libexec/PlistBuddy -c 'Print :RevoBuildDirty' dist/unbin.app/Contents/Info.plist"
