from __future__ import annotations

import fcntl
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Optional


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def get_process_command(pid: int) -> str:
    if pid <= 0:
        return ""
    try:
        out = subprocess.check_output(
            ["/bin/ps", "-p", str(pid), "-o", "command="],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
        return out.strip()
    except Exception:
        return ""


def find_running_ralph_or_agent(project_dir: Path, exclude_pids: Optional[set[int]] = None) -> list[tuple[int, str]]:
    """Checks for any active ralph-cli / ralph-safe-adapter / agy process targeting this repo."""
    exclude = exclude_pids or set()
    matches: list[tuple[int, str]] = []
    ralph_pid_file = project_dir / ".ralph" / "cli.pid"
    if ralph_pid_file.is_file():
        try:
            pid = int(ralph_pid_file.read_text(encoding="utf-8").strip())
            if pid not in exclude and is_pid_alive(pid):
                cmd = get_process_command(pid)
                if cmd:
                    matches.append((pid, cmd))
        except (OSError, ValueError):
            pass
    return matches


class ProcessLockError(RuntimeError):
    pass


class ProcessLock:
    """File-backed exclusive lock with PID + process-identity cross-verification."""

    def __init__(self, lock_path: Path):
        self.lock_path = lock_path
        self._fd: Optional[int] = None

    def acquire(self) -> None:
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            holder = self.read_holder()
            os.close(fd)
            raise ProcessLockError(f"Supervisor 互斥锁已被占用：{holder}")
        self._fd = fd
        payload = {
            "pid": os.getpid(),
            "started_at": time.time(),
            "command": get_process_command(os.getpid()),
        }
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        os.fsync(fd)

    def read_holder(self) -> dict:
        try:
            return json.loads(self.lock_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def is_locked_by_live_process(self) -> bool:
        if not self.lock_path.exists():
            return False
        # Probe actual kernel flock on the persistent inode first so stale PID
        # bytes or recycled PIDs can never falsely report or miss an active lock.
        try:
            fd = os.open(str(self.lock_path), os.O_RDWR)
        except OSError:
            return False
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fd, fcntl.LOCK_UN)
                return False
            except BlockingIOError:
                return True
        finally:
            os.close(fd)

    def release(self) -> None:
        if self._fd is not None:
            # Clear holder metadata while still holding the exclusive flock, and
            # NEVER unlink the lock file (POSIX flock+unlink race allows two
            # processes to hold locks on different inodes simultaneously).
            try:
                os.ftruncate(self._fd, 0)
                os.lseek(self._fd, 0, os.SEEK_SET)
                os.fsync(self._fd)
            except OSError:
                pass
            try:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
