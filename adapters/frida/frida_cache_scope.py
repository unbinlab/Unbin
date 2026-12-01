"""Keep Frida's extracted helpers in a private, short-lived cache."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from pathlib import Path
from typing import Optional


_owned_cache: Optional[Path] = None


def prepare_frida_cache() -> Path:
    """Set XDG_CACHE_HOME to a private temp root before importing ``frida``.

    App workers already receive a root created by FridaCacheScope. Standalone
    workers and benchmarks get their own root, removed at normal process exit.
    An arbitrary inherited XDG cache path is never used for Frida assets.
    """
    global _owned_cache

    current = os.environ.get("XDG_CACHE_HOME")
    temp_root = Path(tempfile.gettempdir()).resolve()
    if current:
        candidate = Path(current)
        try:
            resolved = candidate.resolve(strict=True)
            info = candidate.lstat()
            is_private_run_root = (
                candidate.name.startswith("unbin-frida-cache-")
                and not candidate.is_symlink()
                and resolved.parent == temp_root
                and resolved.is_dir()
                and info.st_mode & 0o777 == 0o700
            )
        except OSError:
            is_private_run_root = False
        if is_private_run_root:
            return resolved

    root = Path(tempfile.mkdtemp(prefix="unbin-frida-cache-", dir=temp_root))
    os.chmod(root, 0o700)
    os.environ["XDG_CACHE_HOME"] = str(root)
    _owned_cache = root
    atexit.register(_cleanup_owned_cache)
    return root


def _cleanup_owned_cache() -> None:
    if _owned_cache is not None:
        shutil.rmtree(_owned_cache, ignore_errors=True)
