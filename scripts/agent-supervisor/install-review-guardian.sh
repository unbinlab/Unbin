#!/usr/bin/env bash
# Explicit, non-automatic installer/sync script for unbin-review-guardian.
# Usage:
#   ./scripts/agent-supervisor/install-review-guardian.sh --check
#   ./scripts/agent-supervisor/install-review-guardian.sh --install
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_BIN="${SCRIPT_DIR}/unbin-review-guardian"
TARGET_BIN="${UNBIN_REVIEW_GUARDIAN_TARGET:-${HOME}/.local/bin/unbin-review-guardian}"
MODE="${1:---check}"

if [[ ! -f "${SOURCE_BIN}" ]]; then
    echo "ERROR: canonical source missing: ${SOURCE_BIN}" >&2
    exit 1
fi

case "${MODE}" in
    --check)
        echo "source=${SOURCE_BIN}"
        echo "target=${TARGET_BIN}"
        if [[ -f "${TARGET_BIN}" ]]; then
            if cmp -s "${SOURCE_BIN}" "${TARGET_BIN}"; then
                echo "status=IN_SYNC"
            else
                echo "status=DIFFERS_FROM_REPO_SOURCE"
            fi
        else
            echo "status=TARGET_MISSING"
        fi
        ;;
    --install)
        mkdir -p "$(dirname "${TARGET_BIN}")"
        if [[ -f "${TARGET_BIN}" ]]; then
            STAMP="$(date +%Y%m%d-%H%M%S)"
            cp -p "${TARGET_BIN}" "${TARGET_BIN}.before-repo-sync-${STAMP}"
            echo "backup=${TARGET_BIN}.before-repo-sync-${STAMP}"
        fi
        cp "${SOURCE_BIN}" "${TARGET_BIN}"
        chmod 0755 "${TARGET_BIN}"
        echo "installed=${TARGET_BIN}"
        ;;
    *)
        echo "Usage: $0 [--check|--install]" >&2
        exit 2
        ;;
esac
