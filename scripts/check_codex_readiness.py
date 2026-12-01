#!/usr/bin/env python3
"""Read-only readiness check for ChatGPT-backed Codex CLI blind evaluation.

Verifies without sending any prompt or user data:
1. Official `codex` CLI is installed (`codex --version`).
2. `codex login status` reports `Logged in using ChatGPT` with API key env vars stripped.
3. Non-sensitive `benchmarks/blind-suite/` public metadata (`corpus_manifest.json`, `tasks_public.json`)
   is present and readable (never reads `answers.sealed.json`).
4. `AgentLoopRuntime.agentTurnJSONSchema` and `CodexSubscriptionRunner` schema override wiring
   exist in `Sources/RevoReverse/`.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    codex_bin = shutil.which("codex")
    if not codex_bin:
        print("ERROR: codex CLI not found in PATH", file=sys.stderr)
        return 1

    env = dict(os.environ)
    for key in ("OPENAI_API_KEY", "CODEX_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"):
        env.pop(key, None)

    ver = subprocess.run([codex_bin, "--version"], env=env, capture_output=True, text=True, timeout=5)
    if ver.returncode != 0:
        print(f"ERROR: codex --version failed: {ver.stderr.strip()}", file=sys.stderr)
        return 1
    print(f"codex_version={(ver.stdout or ver.stderr).strip()}")

    status = subprocess.run([codex_bin, "login", "status"], env=env, capture_output=True, text=True, timeout=10)
    combined = f"{status.stdout}\n{status.stderr}".strip()
    if status.returncode != 0 or "Logged in using ChatGPT" not in combined:
        print(f"ERROR: codex login status is not ChatGPT subscription: {combined}", file=sys.stderr)
        return 1
    print(f"codex_login_status={combined}")

    suite_dir = REPO_ROOT / "benchmarks" / "blind-suite"
    manifest = json.loads((suite_dir / "corpus_manifest.json").read_text(encoding="utf-8"))
    tasks_pub = json.loads((suite_dir / "tasks_public.json").read_text(encoding="utf-8"))
    target_count = len(manifest.get("targets", []))
    task_count = len(tasks_pub.get("tasks", []))
    if target_count < 30 or task_count < 30:
        print(f"ERROR: blind-suite insufficient targets={target_count} tasks={task_count}", file=sys.stderr)
        return 1
    print(f"blind_suite_public_targets={target_count} tasks={task_count}")

    codex_runner_src = (REPO_ROOT / "Sources" / "RevoReverse" / "CodexSubscriptionRunner.swift").read_text(encoding="utf-8")
    agent_loop_src = (REPO_ROOT / "Sources" / "RevoReverse" / "AgentLoopRuntime.swift").read_text(encoding="utf-8")
    if "schemaOverride" not in codex_runner_src or "agentTurnJSONSchema" not in agent_loop_src:
        print("ERROR: Codex schemaOverride or agentTurnJSONSchema missing in Swift sources", file=sys.stderr)
        return 1
    print("codex_schema_wiring=verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
