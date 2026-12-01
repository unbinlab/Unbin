from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path


class StagnationDetector:
    """Detects multi-round lack of real progress by combining plan, git diff, test, and evidence fingerprints."""

    def __init__(self, project_dir: Path, max_stalled_rounds: int = 4):
        self.project_dir = project_dir
        self.max_stalled_rounds = max_stalled_rounds

    def compute_signature(self, *, test_result: str = "UNKNOWN", extra_evidence: str = "") -> str:
        h = hashlib.sha256()

        # 1. Ralph plan file fingerprint
        plan_file = self.project_dir / ".ralph" / "fix_plan.md"
        if plan_file.is_file():
            try:
                h.update(b"plan:")
                h.update(plan_file.read_bytes())
            except OSError:
                pass

        # 2. Git working-tree diff fingerprint (if inside a git repo)
        try:
            diff_out = subprocess.check_output(
                ["git", "-C", str(self.project_dir), "status", "--porcelain"],
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            h.update(b"status:")
            h.update(diff_out)
            diff_stat = subprocess.check_output(
                ["git", "-C", str(self.project_dir), "diff", "--stat"],
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            h.update(b"diff:")
            h.update(diff_stat)
        except Exception:
            pass

        # 3. Test result & evidence fingerprint
        h.update(f"test:{test_result}|ev:{extra_evidence}".encode("utf-8"))
        return h.hexdigest()

    def evaluate(self, previous_signature: str, current_signature: str, current_stalled_rounds: int) -> tuple[bool, int]:
        """Returns (is_stalled, new_stalled_rounds)."""
        if not previous_signature or current_signature != previous_signature:
            return False, 0
        new_count = current_stalled_rounds + 1
        return new_count >= self.max_stalled_rounds, new_count
