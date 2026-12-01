from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path
from typing import Any, Optional

from .models import SupervisorState


class StateManager:
    """Atomic state persistence and corruption-safe recovery for Unbin Supervisor."""

    def __init__(self, state_dir: Path):
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir = self.state_dir / "logs"
        self.logs_dir.mkdir(parents=True, exist_ok=True)

        self.state_file = self.state_dir / "supervisor_state.json"
        self.runtime_file = self.state_dir / "runtime.json"
        self.latest_run_file = self.state_dir / "latest_run.json"
        self.failure_history_file = self.state_dir / "failure_history.jsonl"
        self.lock_file = self.state_dir / "supervisor.lock"
        self.pause_flag = self.state_dir / "pause.flag"
        self.stop_flag = self.state_dir / "stop.flag"
        self.handoff_flag = self.state_dir / "handoff.flag"

    @staticmethod
    def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
        data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True).encode("utf-8")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(str(tmp), str(path))

    def load_state(self) -> tuple[SupervisorState, bool]:
        """Returns (state, recovered_from_corruption)."""
        if not self.state_file.exists():
            return SupervisorState(), False
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("supervisor_state.json root is not an object")
            return SupervisorState.from_dict(raw), False
        except Exception:
            # Preserve corrupt bytes for post-mortem inspection; never silently discard
            backup = self.state_dir / f"supervisor_state.corrupt.{int(time.time())}.json"
            try:
                shutil.copy2(self.state_file, backup)
            except OSError:
                pass
            return SupervisorState(), True

    def save_state(self, state: SupervisorState, now: Optional[float] = None) -> None:
        state.updated_at = now if now is not None else time.time()
        self._atomic_write_json(self.state_file, state.to_dict())

    def save_runtime(self, payload: dict[str, Any]) -> None:
        self._atomic_write_json(self.runtime_file, payload)

    def save_latest_run(self, payload: dict[str, Any]) -> None:
        self._atomic_write_json(self.latest_run_file, payload)

    def append_failure(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
        fd = os.open(str(self.failure_history_file), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def set_pause(self, paused: bool) -> None:
        if paused:
            self.pause_flag.write_text(str(time.time()), encoding="utf-8")
        else:
            self.pause_flag.unlink(missing_ok=True)

    def is_paused(self) -> bool:
        return self.pause_flag.exists()

    def set_stop(self, stopped: bool) -> None:
        if stopped:
            self.stop_flag.write_text(str(time.time()), encoding="utf-8")
        else:
            self.stop_flag.unlink(missing_ok=True)

    def is_stopped(self) -> bool:
        return self.stop_flag.exists()

    def set_handoff(self, requested: bool) -> None:
        if requested:
            self.handoff_flag.write_text(str(time.time()), encoding="utf-8")
        else:
            self.handoff_flag.unlink(missing_ok=True)

    def is_handoff_requested(self) -> bool:
        return self.handoff_flag.exists()
