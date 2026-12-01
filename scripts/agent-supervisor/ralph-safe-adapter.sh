#!/usr/bin/env bash
# Signal-safe Ralph 3.0.0 compatible adapter for Unbin Supervisor.
# Unlike the stock ralph-cli.sh (which deletes .ralph/ on SIGINT/SIGTERM/SIGHUP),
# this adapter preserves .ralph/state.env and .ralph/fix_plan.md on pause/stop/restart,
# and NEVER passes unsupported flags such as `--mode auto`.
set -euo pipefail

PROJECT_ROOT="${RALPH_PROJECT_ROOT:-$(git rev-parse --show-toplevel 2>/dev/null || pwd)}"
STATE_DIR="$PROJECT_ROOT/.ralph"
STATE_FILE="$STATE_DIR/state.env"
PID_FILE="$STATE_DIR/cli.pid"
PLAN_FILE="$STATE_DIR/fix_plan.md"

RALPH_PLUGIN_SCRIPTS="${RALPH_PLUGIN_SCRIPTS:-$HOME/.gemini/config/plugins/ralph-wiggum/scripts}"
AGENT_BIN="${AGENT_BIN:-$HOME/.local/bin/agy}"

if [[ ! -f "$RALPH_PLUGIN_SCRIPTS/lib/state.sh" || ! -f "$RALPH_PLUGIN_SCRIPTS/lib/step.sh" ]]; then
  echo "Error: Ralph plugin scripts not found at $RALPH_PLUGIN_SCRIPTS" >&2
  exit 3
fi

# shellcheck source=/dev/null
source "$RALPH_PLUGIN_SCRIPTS/lib/state.sh"
# shellcheck source=/dev/null
source "$RALPH_PLUGIN_SCRIPTS/lib/step.sh"

[[ ! -f "$PLAN_FILE" || ! -f "$STATE_FILE" ]] && {
  echo "Error: Ralph loop not initialized at $STATE_DIR" >&2
  exit 3
}

if [[ -f "$PID_FILE" ]]; then
  EXISTING_PID=$(cat "$PID_FILE" 2>/dev/null || true)
  if [[ -n "$EXISTING_PID" ]] && kill -0 "$EXISTING_PID" 2>/dev/null; then
    echo "Error: Another ralph process (PID $EXISTING_PID) is already running in this repo." >&2
    exit 3
  fi
fi

echo "$$" > "$PID_FILE"
trap 'rm -f "$PID_FILE"; release_lock 2>/dev/null || true' EXIT

CHILD_PID=""
preserve_and_exit() {
  echo "Ralph adapter received signal; preserving .ralph state for safe resume." >&2
  if [[ -n "$CHILD_PID" ]]; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
  fi
  exit 130
}
trap preserve_and_exit INT TERM HUP

read_state
[[ "$MAX_ITERATIONS" -gt 0 && "$ITERATION" -gt "$MAX_ITERATIONS" ]] && {
  echo "Max iterations ($MAX_ITERATIONS) reached."
  exit 4
}

echo "=== [Iteration $ITERATION] ==="
CURRENT_PROMPT="$(cat "$PLAN_FILE")"
RALPH_CLI_AGENT=1 "$AGENT_BIN" --output-format stream-json -p "$CURRENT_PROMPT" </dev/null &
CHILD_PID=$!
wait "$CHILD_PID" || exit $?
CHILD_PID=""

[[ ! -f "$STATE_FILE" ]] && {
  echo "Ralph loop: state removed without verification." >&2
  exit 1
}

cd "$PROJECT_ROOT"
check_state_safe || exit 1
# Hard release boundary: Ralph must never remove state.env as "COMPLETED"
# simply because its current checklist was exhausted.  The separate release
# checker enforces, in order: Flash 100 -> verified 20/20 -> Neon 3/3 -> 24h.
# Return 7 instead of looping on zero actionable work or fabricating tasks.
if ! grep -Eq '^[[:space:]]*- \[ \]' "$PLAN_FILE"; then
  if ! python3 scripts/release_readiness.py check-ready; then
    echo "RELEASE_GATE_BLOCKED: work queue exhausted but stable-release gates remain unmet. Preserve work; request missing authorization or add genuinely actionable work." >&2
    exit 7
  fi
fi
lock_state || exit 1
STEP_STATUS=0
ralph_step || STEP_STATUS=$?
[[ "$STEP_STATUS" -ne 3 ]] || ralph_advance || STEP_STATUS=1
release_lock

case "$STEP_STATUS" in
  0) echo "Ralph loop finished successfully."; exit 0 ;;
  4) exit 4 ;;
  3) exit 0 ;;
  *) exit 1 ;;
esac
