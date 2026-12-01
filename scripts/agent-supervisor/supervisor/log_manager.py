from __future__ import annotations

import datetime as dt
import os
import re
from pathlib import Path


class LogManager:
    """Size-bounded rotating log manager with automatic secret/token redaction."""

    _SECRET_PATTERNS = [
        (re.compile(r"(?i)(api[_-]?key|token|secret|password|authorization)\s*([=:])\s*([^\s\"'&]+)"), r"\1\2***"),
        (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.I), "Bearer ***"),
        (re.compile(r"sk-[A-Za-z0-9]{16,}"), "sk-***"),
    ]

    def __init__(self, logs_dir: Path, max_bytes: int = 5 * 1024 * 1024, backup_count: int = 5):
        self.logs_dir = logs_dir
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.logs_dir / "supervisor.log"
        self.max_bytes = max_bytes
        self.backup_count = backup_count

    @classmethod
    def redact(cls, text: str) -> str:
        result = text
        for pat, repl in cls._SECRET_PATTERNS:
            result = pat.sub(repl, result)
        return result

    def _rotate_if_needed(self) -> None:
        if not self.log_file.exists():
            return
        try:
            if self.log_file.stat().st_size < self.max_bytes:
                return
        except OSError:
            return
        for idx in range(self.backup_count - 1, 0, -1):
            src = self.logs_dir / f"supervisor.log.{idx}"
            dst = self.logs_dir / f"supervisor.log.{idx + 1}"
            if src.exists():
                os.replace(str(src), str(dst))
        os.replace(str(self.log_file), str(self.logs_dir / "supervisor.log.1"))

    def write(self, message: str, *, timestamp: float | None = None) -> None:
        self._rotate_if_needed()
        ts = dt.datetime.fromtimestamp(timestamp) if timestamp is not None else dt.datetime.now()
        clean = self.redact(message.replace("\r", ""))
        line = f"[{ts.strftime('%Y-%m-%d %H:%M:%S')}] {clean}\n"
        fd = os.open(str(self.log_file), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
        finally:
            os.close(fd)

    def tail(self, lines: int = 50) -> str:
        if not self.log_file.exists():
            return ""
        try:
            content = self.log_file.read_text(encoding="utf-8", errors="replace").splitlines()
            return "\n".join(content[-lines:])
        except OSError:
            return ""
