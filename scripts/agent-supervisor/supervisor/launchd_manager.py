from __future__ import annotations

import os
import plistlib
import subprocess
from pathlib import Path
from typing import Any, Optional

LABEL = "com.unbin.supervisor"


class LaunchdManager:
    """Manages optional macOS user-level LaunchAgent (~/Library/LaunchAgents/com.unbin.supervisor.plist).
    Never installs or enables RunAtLoad automatically without explicit user command."""

    def __init__(
        self,
        *,
        supervisor_bin: Path,
        project_dir: Path,
        state_dir: Path,
        agents_dir: Optional[Path] = None,
    ):
        self.supervisor_bin = supervisor_bin
        self.project_dir = project_dir
        self.state_dir = state_dir
        self.agents_dir = agents_dir or (Path.home() / "Library" / "LaunchAgents")
        self.plist_path = self.agents_dir / f"{LABEL}.plist"

    def build_plist(self, *, run_at_load: bool = False) -> dict[str, Any]:
        logs_dir = self.state_dir / "logs"
        return {
            "Label": LABEL,
            "ProgramArguments": [
                str(self.supervisor_bin.resolve()),
                "start",
                "--project",
                str(self.project_dir.resolve()),
                "--state-dir",
                str(self.state_dir.resolve()),
            ],
            "WorkingDirectory": str(self.project_dir.resolve()),
            "RunAtLoad": run_at_load,
            "KeepAlive": False,
            "StandardOutPath": str(logs_dir / "launchd.stdout.log"),
            "StandardErrorPath": str(logs_dir / "launchd.stderr.log"),
            "EnvironmentVariables": {
                "PATH": f"{str(Path.home() / '.local/bin')}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            },
        }

    def install(self, *, run_at_load: bool = False) -> Path:
        self.agents_dir.mkdir(parents=True, exist_ok=True)
        (self.state_dir / "logs").mkdir(parents=True, exist_ok=True)
        data = plistlib.dumps(self.build_plist(run_at_load=run_at_load))
        self.plist_path.write_bytes(data)
        return self.plist_path

    def uninstall(self) -> bool:
        if self.plist_path.exists():
            subprocess.run(
                ["/bin/launchctl", "bootout", f"gui/{os.getuid()}", str(self.plist_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            self.plist_path.unlink(missing_ok=True)
            return True
        return False

    def status(self) -> dict[str, Any]:
        installed = self.plist_path.exists()
        loaded = False
        if installed:
            proc = subprocess.run(
                ["/bin/launchctl", "print", f"gui/{os.getuid()}/{LABEL}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            loaded = proc.returncode == 0
        return {
            "label": LABEL,
            "plist_path": str(self.plist_path),
            "installed": installed,
            "loaded": loaded,
        }
