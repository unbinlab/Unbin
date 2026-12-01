"""Identity-checked, bounded cleanup for a process returned by Frida spawn."""

from __future__ import annotations

import ctypes
import os
import signal
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


_PROC_PIDTBSDINFO = 3
_SZOMB = 5
# proc_pidpath accepts PROC_PIDPATHINFO_MAXSIZE (4 * MAXPATHLEN), 4096 on macOS.
_MAX_PATH = 4_096
_termination_lock = threading.Lock()


class ProcessGuardError(RuntimeError):
    pass


class ProcessTerminationError(ProcessGuardError):
    pass


@dataclass(frozen=True)
class ProcessSnapshot:
    pid: int
    executable_path: str
    start_seconds: int
    start_microseconds: int
    status: int


@dataclass(frozen=True)
class SpawnedProcessIdentity:
    pid: int
    executable_path: str
    start_seconds: int
    start_microseconds: int


class _ProcBSDInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


def _normalized_path(path: str | os.PathLike[str]) -> str:
    return os.path.realpath(os.path.abspath(os.fspath(path)))


def read_process_snapshot(pid: int) -> ProcessSnapshot | None:
    """Read Darwin PID, executable path, start time and state without signaling it."""
    if sys.platform != "darwin":
        raise ProcessGuardError("Frida target cleanup requires macOS libproc.")
    if pid <= 1:
        raise ProcessGuardError("Refusing to inspect a protected process ID.")

    try:
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
        pid_info = libproc.proc_pidinfo
        pid_info.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                             ctypes.c_void_p, ctypes.c_int]
        pid_info.restype = ctypes.c_int
        pid_path = libproc.proc_pidpath
        pid_path.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
        pid_path.restype = ctypes.c_int
    except (OSError, AttributeError) as error:
        raise ProcessGuardError(f"Cannot load Darwin process inspection API: {error}") from error

    info = _ProcBSDInfo()
    info_size = ctypes.sizeof(info)
    received = pid_info(pid, _PROC_PIDTBSDINFO, 0, ctypes.byref(info), info_size)
    if received == 0:
        return None
    if received != info_size or info.pbi_pid != pid:
        raise ProcessGuardError("Darwin process identity data was incomplete or inconsistent.")

    path_buffer = ctypes.create_string_buffer(_MAX_PATH)
    path_length = pid_path(pid, path_buffer, len(path_buffer))
    if path_length <= 0:
        return None
    executable_path = os.fsdecode(path_buffer.value)
    return ProcessSnapshot(
        pid=pid,
        executable_path=_normalized_path(executable_path),
        start_seconds=int(info.pbi_start_tvsec),
        start_microseconds=int(info.pbi_start_tvusec),
        status=int(info.pbi_status),
    )


def capture_spawned_process(
    pid: int,
    executable_path: str,
    *,
    _reader: Callable[[int], ProcessSnapshot | None] = read_process_snapshot,
) -> SpawnedProcessIdentity:
    """Bind a fresh Frida PID to its exact executable and kernel start time."""
    if pid <= 1 or not os.path.isabs(executable_path) or not os.path.isfile(executable_path):
        raise ProcessGuardError("Frida returned an invalid PID or executable path.")
    expected_path = _normalized_path(executable_path)
    snapshot = _reader(pid)
    if snapshot is None or snapshot.status == _SZOMB:
        raise ProcessGuardError("The just-spawned Frida target is no longer inspectable.")
    if snapshot.pid != pid or snapshot.executable_path != expected_path:
        raise ProcessGuardError("Frida-spawned PID does not match the requested executable.")
    return SpawnedProcessIdentity(pid, expected_path, snapshot.start_seconds, snapshot.start_microseconds)


def _matches_identity(snapshot: ProcessSnapshot | None, identity: SpawnedProcessIdentity) -> bool:
    return bool(
        snapshot is not None
        and snapshot.status != _SZOMB
        and snapshot.pid == identity.pid
        and snapshot.executable_path == identity.executable_path
        and snapshot.start_seconds == identity.start_seconds
        and snapshot.start_microseconds == identity.start_microseconds
    )


def terminate_spawned_process(
    identity: SpawnedProcessIdentity,
    *,
    timeout: float = 0.75,
    poll_interval: float = 0.025,
    _reader: Callable[[int], ProcessSnapshot | None] = read_process_snapshot,
    _send_signal: Callable[[int, int], None] = os.kill,
    _clock: Callable[[], float] = time.monotonic,
    _sleep: Callable[[float], None] = time.sleep,
) -> bool:
    """SIGKILL only the same PID, image path, and kernel start time; wait boundedly.

    Returns False if the spawned process already exited or its PID now belongs to
    another process. It never falls back to an unverified Frida RPC kill.
    """
    if timeout < 0 or timeout > 5 or poll_interval <= 0:
        raise ValueError("termination timeout must be within 0...5 seconds")
    with _termination_lock:
        snapshot = _reader(identity.pid)
        if not _matches_identity(snapshot, identity):
            return False

        # Recheck immediately before signaling to avoid acting on a recycled PID.
        snapshot = _reader(identity.pid)
        if not _matches_identity(snapshot, identity):
            return False
        try:
            _send_signal(identity.pid, signal.SIGKILL)
        except ProcessLookupError:
            return True

        deadline = _clock() + timeout
        while True:
            if not _matches_identity(_reader(identity.pid), identity):
                return True
            if _clock() >= deadline:
                raise ProcessTerminationError(
                    f"Owned Frida target PID {identity.pid} remained alive after SIGKILL."
                )
            _sleep(min(poll_interval, max(0, deadline - _clock())))
