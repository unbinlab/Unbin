from __future__ import annotations

"""Independent login-time Supervisor watchdog.

One launchd StartInterval job is all that is installed; there is no second
background developer.  The watchdog does NOT kill an existing supervisor,
does NOT run an agent if Ralph/agy is still alive, does NOT bypass explicit
stop/pause/authorization, and persists its cooldown across Mac restarts.
"""

import fcntl
import json
import re
import os
import subprocess
import time
from pathlib import Path
from typing import Callable, Optional

from .state_manager import StateManager
from .models import FailureCategory, SupervisorStatus
from .lock import find_running_ralph_or_agent

LABEL = "com.unbin.supervisor-watchdog"
HOME = Path.home()
DEFAULT_PROJECT = HOME / "Documents/Revo-Reverse"
DEFAULT_STATE = HOME / ".local/state/unbin-supervisor"
DEFAULT_BINARY = DEFAULT_PROJECT / "scripts/agent-supervisor/unbin-supervisor"

AUTO_RESUME = {
    SupervisorStatus.RUNNING.value,
    SupervisorStatus.RETRY_BACKOFF.value,
    SupervisorStatus.COOLDOWN_QUOTA.value,
}
TRANSIENT_FAILURES = {
    FailureCategory.NETWORK_TRANSIENT.value,
    FailureCategory.QUOTA_EXHAUSTED.value,
    FailureCategory.AGENT_TIMEOUT.value,
    FailureCategory.AGENT_CRASH.value,
}
# Never silently restart deliberate stop, policy/authorization block,
# completed plan, manual pause, configuration error, or real stagnation.
TERMINAL = {
    SupervisorStatus.STOPPED.value,
    SupervisorStatus.PAUSED.value,
    SupervisorStatus.ACTION_REQUIRED.value,
    SupervisorStatus.CONFIG_ERROR.value,
    SupervisorStatus.STALLED.value,
    SupervisorStatus.COMPLETED.value,
}

def _process_command(pid: object) -> str:
    if not isinstance(pid, int) or pid <= 1:
        return ""
    try:
        return subprocess.check_output(
            ["/bin/ps", "-p", str(pid), "-o", "command="],
            text=True, stderr=subprocess.DEVNULL, timeout=3).strip()
    except (OSError, subprocess.SubprocessError):
        return ""

def _is_supervisor_process(pid: object) -> bool:
    cmd = _process_command(pid)
    return "scripts/agent-supervisor/unbin-supervisor" in cmd and " start " in (" " + cmd + " ")

def _in_project_cwd(pid: int, project: Path) -> bool:
    """Detect a writer even when its full -p prompt has no project path.

    Mac lsof reports fd cwd with an n/path entry. A failed probe is
    considered uncertain, not proof that a possible writer is safe.
    """
    try:
        output=subprocess.check_output(
            ["/usr/sbin/lsof","-a","-p",str(pid),"-d","cwd","-Fn"],
            text=True,stderr=subprocess.DEVNULL,timeout=3)
        for line in output.splitlines():
            if line.startswith("n"):
                cwd=Path(line[1:]).resolve()
                if cwd==project.resolve() or project.resolve() in cwd.parents:
                    return True
        return False
    except (OSError,subprocess.SubprocessError,ValueError):
        return True  # Potential writer, do not take a second launch risk.

def _is_known_read_only_sentinel(pid: int, cmd: str) -> bool:
    """Exclude ONLY our dedicated, read-only Flash reviewer from writer scans.

    The independent release sentinel is a --mode plan/JSON reviewer with no
    tools; its prompt mentions the repository path, which previously made the
    conservative orphan scanner think it was a project-writing agent.
    A generic agy prompt (including the real Ralph writer) is NEVER ignored.
    Fail closed if the reviewer parent cannot be verified.
    """
    normalized = " " + cmd.strip() + " "
    if not re.match(r"^(?:/\S+?/)?agy\s", cmd.strip()):
        return False
    if not all(flag in normalized for flag in
               (" --model gemini-3.8-flash-high ",
                " --mode plan ", " --output-format json ", " -p ")):
        return False
    if "你是独立的 Unbin v0.1 发布状态审核员" not in cmd:
        return False
    try:
        ppid = int(subprocess.check_output(
            ["/bin/ps", "-p", str(pid), "-o", "ppid="],
            text=True, stderr=subprocess.DEVNULL, timeout=3).strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    parent = _process_command(ppid)
    return (str(HOME / ".local/bin/unbin-release-sentinel") in parent
            and "unbin-supervisor" not in parent)


def _load(path: Path) -> dict:
    try:
        value = json.loads(path.read_text("utf8"))
        return value if isinstance(value,dict) else {}
    except (OSError,ValueError):
        return {}

def _write(path: Path, obj: dict) -> None:
    import tempfile
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp=tempfile.mkstemp(prefix=".watchdog-",dir=path.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,"w",encoding="utf8") as f:
            json.dump(obj,f,ensure_ascii=False,indent=2)
            f.write("\n")
            f.flush();os.fsync(f.fileno())
        os.replace(temp,path)
    finally:
        try: os.unlink(temp)
        except FileNotFoundError:pass

def _log(state_dir: Path, message: str) -> None:
    path=state_dir/"logs/watchdog.log"
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("a",encoding="utf8") as f:
        f.write(time.strftime("%Y-%m-%d %H:%M:%S") + " " + message[:260] + "\n")

def _held_lock(state_dir: Path) -> bool:
    """Check real fcntl lock, not old PID bytes that may be reused."""
    path=state_dir/"supervisor.lock"
    fd=os.open(path,os.O_RDWR|os.O_CREAT,0o600)
    try:
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            fcntl.flock(fd,fcntl.LOCK_UN)
            return False
        except BlockingIOError:
            return True
    finally:
        os.close(fd)

def maybe_recover(
    project: Path = DEFAULT_PROJECT,
    state_dir: Path = DEFAULT_STATE,
    binary: Path = DEFAULT_BINARY,
    *,
    clock: Callable[[],float] = time.time,
    start: Optional[Callable[[Path,Path,Path],int]] = None,
) -> str:
    """Return a machine-readable disposition; no live process is disrupted."""
    if start is None:
        start=_start_detached
    state_dir.mkdir(parents=True,exist_ok=True)
    lock=state_dir/"supervisor-watchdog.lock"
    fd=os.open(lock,os.O_RDWR|os.O_CREAT,0o600)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return "WATCHDOG_ALREADY_RUNNING"
        now=clock()
        mgr=StateManager(state_dir)
        state,corrupt=mgr.load_state()
        if corrupt:return "STATE_CORRUPT_ACTION_REQUIRED"
        if mgr.stop_flag.exists():return "STOP_REQUESTED"
        if mgr.pause_flag.exists():return "PAUSE_REQUESTED"
        if state.status in TERMINAL:return "TERMINAL_"+state.status
        if not (project/".ralph/state.env").is_file():
            return "NO_ACTIVE_RALPH_PLAN"
        if not (project/".ralph/fix_plan.md").is_file():
            return "NO_PLAN_FILE"
        if state.status==SupervisorStatus.FAILED.value:
            if state.last_error_category not in TRANSIENT_FAILURES:
                return "FATAL_ERROR_MANUAL_ACTION"
        elif state.status not in AUTO_RESUME:
            return "NOT_RECOVERABLE_"+str(state.status)
        # PID must match a real Supervisor start, not merely a reused PID.
        if _is_supervisor_process(state.supervisor_pid):
            return "SUPERVISOR_ALIVE"
        # fcntl lock is held by some process: absolutely no double starts.
        if _held_lock(state_dir):
            return "SUPERVISOR_LOCK_HELD"
        # An orphaned Ralph adapter can retain the active write lock or still
        # modify the project after its Supervisor dies. Never start beside it.
        active=find_running_ralph_or_agent(project)
        if active:return "AGENT_STILL_ACTIVE"
        # After an unexpected Supervisor death, the PID file can be gone
        # while the writer still lives. The current agy CLI is invoked with
        # --output-format stream-json *before* -p; never match only "agy -p".
        # Inspect adapter paths and model CLIs with an explicit project ref.
        try:
            allproc=subprocess.check_output(
                ["/bin/ps","-axo","pid=,command="],text=True,timeout=5)
            for row in allproc.splitlines():
                match=re.match(r"\s*(\d+)\s+(.*)$",row)
                if not match:
                    continue
                pid=int(match.group(1))
                cmd=match.group(2)
                # Match the PROCESS EXECUTABLE, not arbitrary words embedded
                # in arguments. Antigravity's long-lived scheduled reviewer
                # stores a full instruction prompt mentioning "agy -p" and
                # the project path; it is not itself an orphaned writer.
                stripped=cmd.strip()
                real_adapter=bool(re.match(
                    r"^(?:(?:/bin/(?:bash|zsh|sh))\s+)?\S*/ralph-safe-adapter\.sh(?:\s|$)",
                    stripped))
                real_agy=bool(re.match(r"^\S*/agy(?:\s|$)",stripped)
                    and re.search(r"(?:^|\s)(?:-p|--prompt)(?:\s|=)",stripped))
                possible=real_adapter or real_agy
                if possible and not _is_known_read_only_sentinel(pid, cmd) and (
                    str(project) in cmd or _in_project_cwd(pid,project)):
                    return "ORPHAN_AGENT_ALIVE"
        except (OSError,subprocess.SubprocessError):
            return "PROCESS_SCAN_UNAVAILABLE"
        if not binary.is_file() or not os.access(binary,os.X_OK):
            return "SUPERVISOR_BINARY_MISSING"
        tracker=state_dir/"watchdog-restarts.json"
        history=_load(tracker)
        recent=[t for t in history.get("attempts",[])
                if isinstance(t,(float,int)) and now-86400 < t <= now]
        # Conservative cap: repeated hard crashes must stop, not generate an
        # unlimited billing/agent loop across login and reboot.
        if len(recent)>=6:return "WATCHDOG_24H_RESTART_LIMIT"
        last=max(recent,default=0)
        # Grace period for failed supervisor after own bounded 8 retries.
        cooldown=1800 if state.status==SupervisorStatus.FAILED.value else 120
        if last and now-last<cooldown:return "RESTART_BACKOFF"
        if state.next_retry_at and now<float(state.next_retry_at):
            return "SUPERVISOR_COOLDOWN"
        # Record BEFORE attempting to launch so even failed execs are bounded.
        _write(tracker,{"attempts":recent+[now],"last_reason":state.last_error_category,
                        "last_status":state.status})
        try:
            pid=start(project,state_dir,binary)
        except (OSError,subprocess.SubprocessError) as e:
            _log(state_dir,"WATCHDOG_LAUNCH_FAILED "+str(e))
            return "WATCHDOG_LAUNCH_FAILED"
        _log(state_dir,f"WATCHDOG_LAUNCHED pid={pid} from={state.status}")
        return "WATCHDOG_LAUNCHED"
    finally:
        try:fcntl.flock(fd,fcntl.LOCK_UN)
        except OSError:pass
        os.close(fd)

def _start_detached(project: Path,state_dir: Path,binary: Path) -> int:
    log_path=state_dir/"logs/watchdog-supervisor.log"
    log_path.parent.mkdir(parents=True,exist_ok=True)
    with log_path.open("ab",buffering=0) as out:
        p=subprocess.Popen(
            [str(binary),"start","--caffeinate"],cwd=project,
            stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,
            start_new_session=True,close_fds=True,
        )
    return p.pid

def main() -> int:
    result=maybe_recover()
    # Silent normal health checks. Log only unexpected or useful transitions.
    if result not in {"SUPERVISOR_ALIVE","SUPERVISOR_LOCK_HELD",
                      "NO_ACTIVE_RALPH_PLAN","STOP_REQUESTED","PAUSE_REQUESTED"}:
        _log(DEFAULT_STATE,result)
    print(result)
    return 0

if __name__=="__main__":
    raise SystemExit(main())
