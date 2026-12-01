#!/bin/bash
# Fail-closed public entrypoint for release packaging. A standalone
# 'check' does not authorize a later build; gate and action must be atomic.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec python3 "$ROOT/scripts/self_check_gate.py" run --action release-packaging --   /bin/bash "$ROOT/scripts/.build-app-impl.sh" "$@"
