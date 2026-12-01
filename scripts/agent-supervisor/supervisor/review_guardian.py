#!/usr/bin/env python3
"""Single launchd watchdog entrypoint plus release-review state coordinator.

Canonical in-repo source for ~/.local/bin/unbin-review-guardian.
Outside product source fingerprint. Never approves reviews, changes matrix,
changes developer authorizations, clears 24h runtime, or starts a second writer.
Checks the *existing* release_readiness.py for every decision.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import plistlib
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HOME = Path.home()
PROJECT = HOME / "Documents/Revo-Reverse"
DIR = HOME / ".local/state/unbin-supervisor"
PACKAGE = PROJECT / "scripts/agent-supervisor"
if str(PACKAGE) not in sys.path:
    sys.path.insert(0, str(PACKAGE))

from supervisor import watchdog
from supervisor.models import SupervisorStatus
from supervisor.state_manager import StateManager

WAIT = "WAITING_REVIEW"
WATCH = DIR / "review-guardian.json"
GUARD_LOCK = DIR / "review-guardian.lock"
LOG = DIR / "logs/review-guardian.log"
READY = PROJECT / "scripts/release_readiness.py"
FLASH = DIR / "release-progress.json"
MODEL_ERROR = DIR / "release-sentinel-errors.log"
RUNNER = PACKAGE / "unbin-supervisor"
RESCUER = HOME / ".local/bin/unbin-fault-rescuer"
REPAIR_STATE = DIR / "auto-repair-state.json"
REPAIR_DIAG = DIR / "auto-repair-diagnosis.md"
REPAIR_LOCK = DIR / "fault-rescuer.lock"
WAKE_STATE = DIR / "night-ac-wake.json"
BACKOFF_SECONDS = 3600
REVIEW_ITEM_IDS = (121, 122, 123, 124)
FINAL_GATE_TASK_ID = 213
REVIEW_SIGNAL_PREFIXES = (
    "FLASH_REQUIRES_FIX:",
    "NEW_FLASH_FEEDBACK:",
    "NEON_REQUIRES_FIX:",
    "FLASH_100:",
    "NEON_3_OF_3:",
    "DIAGNOSIS_READY:",
    "REVALIDATION_REQUIRED:",
)


def read(path: Path) -> dict:
    try:
        o = json.loads(path.read_text("utf8"))
        return o if isinstance(o, dict) else {}
    except (OSError, ValueError):
        return {}


def persist(obj: dict) -> None:
    watchdog._write(WATCH, obj)


def log(msg: str) -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with LOG.open("a", encoding="utf8") as f:
        f.write(
            datetime.now().astimezone().isoformat(timespec="seconds")
            + " "
            + msg[:350]
            + "\n"
        )


def report() -> dict:
    try:
        r = subprocess.run(
            [sys.executable, str(READY), "report"],
            cwd=PROJECT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=20,
        )
        if r.returncode:
            raise ValueError("release_readiness report failed: " + r.stderr[:210])
        o = json.loads(r.stdout)
        if not isinstance(o, dict) or o.get("stage") not in {
            "WAIT_FLASH_100",
            "CHECK_20",
            "NEON_HIGH_FINAL",
            "WAIT_24H",
            "READY",
        }:
            raise ValueError("readiness stage invalid")
        if (
            not isinstance(o.get("source_fingerprint"), str)
            or len(o["source_fingerprint"]) != 64
        ):
            raise ValueError("readiness fingerprint invalid")
        if not isinstance(o.get("passed"), int) or o["passed"] < 0 or o["passed"] > 20:
            raise ValueError("readiness pass count invalid")
        return o
    except (subprocess.TimeoutExpired, OSError, ValueError) as e:
        raise ValueError(str(e)[:250]) from e


def plan() -> dict:
    try:
        content = (PROJECT / ".ralph/fix_plan.md").read_text("utf8")
    except OSError:
        return {}
    found = re.findall(r"(?m)^-\s*\[([ xX])\]\s*(\d+)\.", content)
    return {int(n): mark.lower() == "x" for mark, n in found if int(n) in REVIEW_ITEM_IDS}


def genuine_backlog_signal(r: dict) -> str:
    """Rescue *real* unfinished engineering work, never synthetic time filler.

    The fingerprint changes only when the uncompleted task set changes.
    A persistent handled signal cannot endlessly relaunch an unchanged queue.
    """
    try:
        content = (PROJECT / ".ralph/fix_plan.md").read_text("utf8")
    except OSError:
        return ""
    pending = []
    for match in re.finditer(r"(?m)^-\s*\[ \]\s*(\d{3})\.\s*(.+)$", content):
        number = int(match.group(1))
        if 125 <= number <= 299 and number != FINAL_GATE_TASK_ID:
            pending.append(str(number) + ":" + match.group(2).strip())
    if not pending:
        return ""
    digest = hashlib.sha256("\n".join(pending).encode()).hexdigest()[:20]
    return "GENUINE_BACKLOG:" + r["source_fingerprint"] + ":" + digest


def phase(r: dict) -> bool:
    # Only 20/20, reviewed source, and pending independent review qualifies
    # for idle wait instead of a repeated agent loop.
    return r.get("passed") == 20 and r.get("stage") in {
        "WAIT_FLASH_100",
        "NEON_HIGH_FINAL",
        "WAIT_24H",
    }


def fresh_audit_feedback(r: dict, handled=()) -> str:
    """Only act on a complete, current three-session audit set after Flash 100%."""
    fp = r.get("source_fingerprint")
    if not fp or r.get("flash_confirmed") is not True or r.get("passed") != 20:
        return ""
    folder = DIR / "release-audits" / fp
    if not folder.exists():
        return ""
    flash = read(DIR / "release-progress.json")
    try:
        first = datetime.fromisoformat(str(flash["first_ready_at"]).replace("Z", "+00:00"))
        if first.tzinfo is None:
            return ""
        first = first.astimezone(timezone.utc)
    except (KeyError, TypeError, ValueError, OverflowError):
        return ""
    now = datetime.now(timezone.utc)
    records = []
    conversations = []
    for n in range(1, 4):
        v = read(folder / f"neon-{n}/verdict.json")
        try:
            started = datetime.fromisoformat(
                str(v["review_started_at"]).replace("Z", "+00:00")
            )
            finished = datetime.fromisoformat(
                str(v["review_finished_at"]).replace("Z", "+00:00")
            )
        except (KeyError, TypeError, ValueError, OverflowError):
            return ""
        if started.tzinfo is None or finished.tzinfo is None:
            return ""
        started = started.astimezone(timezone.utc)
        finished = finished.astimezone(timezone.utc)
        conv = v.get("conversation_id")
        if (
            v.get("review_id") != n
            or v.get("model") != "gemini-4-neon-high"
            or v.get("source_fingerprint") != fp
            or v.get("matrix_sha256") != r.get("matrix_sha256")
            or not isinstance(conv, str)
            or len(conv) <= 12
            or not first <= started <= finished <= now
            or (finished - started).total_seconds() > 2500
        ):
            return ""
        blockers = v.get("blockers")
        if v.get("verdict") == "READY_FOR_FIRST_STABLE_RELEASE":
            if (
                v.get("release_ready") is not True
                or blockers != []
                or len(v.get("evidence", [])) < 2
            ):
                return ""
        elif v.get("verdict") == "NOT_READY":
            if (
                v.get("failure_kind") != "REVIEW_REJECTED"
                or v.get("release_ready") is not False
                or not isinstance(blockers, list)
                or not blockers
            ):
                return ""
        else:
            return ""
        records.append((n, v))
        conversations.append(conv)
    if len(set(conversations)) != 3:
        return ""
    # Wait for every independent post-Flash review before resuming the writer.
    for n, v in records:
        if v.get("verdict") == "NOT_READY":
            signal = f"NEON_REQUIRES_FIX:{fp}:{n}:{v.get('review_finished_at', '')}"
            legacy = f"NEON_REQUIRES_FIX:{n}:{v.get('review_finished_at', '')}"
            if signal not in handled and legacy not in handled:
                return signal
    return ""


def diagnosis_handoff_signal(r: dict) -> str:
    """A genuine, verified new diagnosis is another actionable work item."""
    d = read(REPAIR_STATE)
    if (
        d.get("status") != "READY"
        or d.get("source_fingerprint") != r.get("source_fingerprint")
        or not isinstance(d.get("diagnosis_hash"), str)
        or not REPAIR_DIAG.is_file()
    ):
        return ""
    return "DIAGNOSIS_READY:" + r["source_fingerprint"] + ":" + d["diagnosis_hash"][:20]


def rescuer_busy() -> bool:
    REPAIR_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(REPAIR_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
    finally:
        os.close(fd)


def initiate_diagnosis() -> str:
    """Starts an isolated, bounded read-only diagnosis, never a second writer."""
    if not RESCUER.is_file() or rescuer_busy():
        return "REPAIR_UNAVAILABLE_OR_ALREADY_RUNNING"
    probe = subprocess.run(
        [str(RESCUER), "--check"], cwd=DIR, capture_output=True, text=True, timeout=12
    )
    if probe.returncode or probe.stdout.strip() not in ("NEW_INCIDENT", "DIAGNOSE_NOW"):
        return "REPAIR_" + probe.stdout.strip()[:70]
    with (DIR / "logs/auto-repair-spawn.log").open("ab", buffering=0) as out:
        proc = subprocess.Popen(
            [str(RESCUER), "--run"],
            cwd=DIR,
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    log("DIAGNOSTIC_AGENT_LAUNCHED pid=" + str(proc.pid))
    return "DIAGNOSTIC_AGENT_LAUNCHED"


def signal_for(
    r: dict, p: dict, flash: dict, baseline: dict, last_signal="", handled=()
) -> str:
    """Resume only for a new, machine-supported actionable review milestone."""
    fp = r["source_fingerprint"]
    handled = set(handled) | {last_signal}
    if r.get("release_ready") is True:
        return "READY:" + fp
    if r.get("passed") != 20:
        return "REVALIDATION_REQUIRED:" + fp + ":" + str(r.get("passed"))
    if r.get("flash_confirmed") is True:
        audit_feedback = fresh_audit_feedback(r, handled)
        if audit_feedback and audit_feedback not in handled:
            return audit_feedback
    else:
        # Fresh review feedback is actionable even when its conservative score
        # stays flat; use the blocker hash and recorded review time to dedupe.
        feedback = flash.get("last_valid_assessment")
        if not isinstance(feedback, dict):
            feedback = (
                flash
                if flash.get("review_ok") is True and flash.get("last_attempt_ok") is True
                else {}
            )
        candidate = feedback.get("automated_release_candidate", {})
        if feedback.get("valid") is True or (
            feedback is flash
            and flash.get("review_ok") is True
            and flash.get("last_attempt_ok") is True
        ):
            if (
                feedback.get("review_scope") == "RELEASE_CANDIDATE_ONLY"
                and feedback.get("source_fingerprint") == fp
                and feedback.get("criteria_definition_hash")
                == flash.get("criteria_definition_hash")
                and bool(candidate.get("verified"))
                and feedback.get("checked_at") != baseline.get("checked_at")
                and isinstance(feedback.get("progress_percent"), int)
                and 0 <= feedback.get("progress_percent", -1) <= 100
            ):
                candidate_signal = (
                    "NEW_FLASH_FEEDBACK:"
                    + fp
                    + ":"
                    + str(feedback.get("progress_percent"))
                    + ":"
                    + hashlib.sha256(str(feedback.get("blocker", "")).encode()).hexdigest()[
                        :12
                    ]
                )
                if candidate_signal not in handled:
                    return candidate_signal
        if (
            flash.get("review_scope") == "RELEASE_CANDIDATE_ONLY"
            and flash.get("review_ok") is True
            and flash.get("last_attempt_ok") is True
            and flash.get("source_fingerprint") == fp
            and flash.get("release_ready") is False
            and bool(flash.get("automated_release_candidate", {}).get("verified"))
            and isinstance(flash.get("blocker"), str)
            and flash["blocker"].strip()
        ):
            veto = (
                "FLASH_REQUIRES_FIX:"
                + fp
                + ":"
                + str(flash.get("criteria_definition_hash") or "")
            )
            if veto not in handled:
                return veto
    if r.get("flash_confirmed") is True:
        if 121 in p and not p[121] or 122 in p and not p[122]:
            return "FLASH_100:" + fp
        if r.get("audit_passed") == 3 and 123 in p and not p[123]:
            return "NEON_3_OF_3:" + fp
    d = diagnosis_handoff_signal(r)
    if d and d not in handled:
        return d
    backlog = genuine_backlog_signal(r)
    if backlog and backlog not in handled:
        return backlog
    return backlog if backlog in handled else ""


def safe_to_reclassify(mgr: StateManager, state) -> bool:
    if state.agent_pid is not None or mgr.stop_flag.exists() or mgr.pause_flag.exists():
        return False
    if watchdog._is_supervisor_process(state.supervisor_pid):
        return False
    if watchdog._held_lock(DIR):
        return False
    if watchdog.find_running_ralph_or_agent(PROJECT):
        return False
    if rescuer_busy():
        return False
    return True


def maybe_status_wait(
    mgr: StateManager, state, r: dict, flash: dict, w: dict
) -> str:
    if not phase(r):
        return "NO_REVIEW_WAIT_PHASE"
    if not safe_to_reclassify(mgr, state):
        return "ACTIVE_OR_UNCERTAIN_WRITER"
    state.status = WAIT
    state.stalled_rounds = 0
    state.agent_pid = None
    state.supervisor_pid = None
    state.last_error_message = (
        "等待独立审核（"
        + r["stage"]
        + "）；后台每90秒检查，新有效结论或明确修复任务出现时自动恢复；不空转计时"
    )
    mgr.save_state(state)
    w.update(
        {
            "version": 1,
            "source_fingerprint": r["source_fingerprint"],
            "phase": r["stage"],
            "baseline": {
                "checked_at": flash.get("checked_at"),
                "progress_percent": flash.get("progress_percent", 0),
            },
            "entered_at": time.time(),
            "last_signal": w.get("last_signal", ""),
            "machine_passed": r["passed"],
            "machine_audits": r.get("audit_passed", 0),
            "last_checked_at": time.time(),
        }
    )
    persist(w)
    log("ENTER_WAITING_REVIEW from STALLED stage=" + r["stage"] + " 20/20")
    return "ENTERED_WAITING_REVIEW"


def launch_verified_review_resume(mgr: StateManager, state, signal: str) -> str:
    """Bound one writer restart to a new, verified review signal.

    This path is reached only after the ordinary watchdog passed its safety
    checks and stopped solely at the hard-crash quota. Review handoffs have
    per-signal deduplication, a 120-second cooldown, and live-writer/lock checks;
    ordinary crash history and its independent limit stay untouched.
    """
    if (
        not isinstance(signal, str)
        or len(signal) > 256
        or not signal.startswith(REVIEW_SIGNAL_PREFIXES)
    ):
        return "REVIEW_SIGNAL_INVALID"
    if not safe_to_reclassify(mgr, state):
        return "REVIEW_RESUME_PRECONDITION_FAILED"
    fresh, _ = mgr.load_state()
    if fresh.status != SupervisorStatus.RETRY_BACKOFF.value:
        return "REVIEW_RESUME_STATE_CHANGED"
    if (
        mgr.stop_flag.exists()
        or mgr.pause_flag.exists()
        or not (PROJECT / ".ralph/state.env").is_file()
        or not (PROJECT / ".ralph/fix_plan.md").is_file()
        or not RUNNER.is_file()
        or not os.access(RUNNER, os.X_OK)
    ):
        return "REVIEW_RESUME_PRECONDITION_FAILED"
    now = time.time()
    crash = read(DIR / "watchdog-restarts.json")
    recent_crash = [
        x
        for x in crash.get("attempts", [])
        if isinstance(x, (int, float)) and now - 86400 < x <= now
    ]
    cooldown = 1800 if fresh.status == SupervisorStatus.FAILED.value else 120
    if recent_crash and now - max(recent_crash) < cooldown:
        return "RESTART_BACKOFF"
    if fresh.next_retry_at and now < float(fresh.next_retry_at):
        return "SUPERVISOR_COOLDOWN"
    tracker = DIR / "watchdog-review-restarts.json"
    history = read(tracker)
    attempts = [
        x
        for x in history.get("attempts", [])
        if isinstance(x, dict)
        and isinstance(x.get("at"), (int, float))
        and now - 86400 < x["at"] <= now
        and isinstance(x.get("signal_sha256"), str)
    ]
    digest = hashlib.sha256(signal.encode("utf8")).hexdigest()
    if any(x["signal_sha256"] == digest for x in attempts):
        return "REVIEW_SIGNAL_ALREADY_ATTEMPTED"
    last = max((x["at"] for x in attempts), default=0)
    if last and now - last < 120:
        return "RESTART_BACKOFF"
    try:
        pid = watchdog._start_detached(PROJECT, DIR, RUNNER)
    except (OSError, subprocess.SubprocessError) as e:
        log("VERIFIED_REVIEW_LAUNCH_FAILED " + str(e)[:180])
        return "WATCHDOG_REVIEW_LAUNCH_FAILED"
    watchdog._write(
        tracker,
        {
            "attempts": attempts + [{"at": time.time(), "signal_sha256": digest}],
            "last_status": fresh.status,
        },
    )
    log("VERIFIED_REVIEW_LAUNCHED pid=" + str(pid) + " signal=" + digest[:12])
    return "WATCHDOG_REVIEW_LAUNCHED"


def maybe_resume(mgr: StateManager, state, r: dict, flash: dict, w: dict) -> str:
    if not safe_to_reclassify(mgr, state):
        return "WAITING_REVIEW_WRITER_UNCERTAIN"
    stored = w.get("handled_review_signals")
    history = (
        [entry for entry in stored if isinstance(entry, str)]
        if isinstance(stored, list)
        else []
    )
    if w.get("last_signal"):
        history.append(w["last_signal"])
    if r["source_fingerprint"] != w.get("source_fingerprint"):
        sig = "SOURCE_CHANGED:" + r["source_fingerprint"]
    else:
        sig = signal_for(
            r, plan(), flash, w.get("baseline", {}), w.get("last_signal", ""), history
        )
    if not sig:
        # This is a live monitoring state, NOT completed or abandoned.
        # Persist a heartbeat for the terminal viewer and external diagnostics.
        if (
            time.time() - float(w.get("last_checked_at") or 0) > 240
            or w.get("machine_passed") != r["passed"]
            or w.get("machine_audits") != r.get("audit_passed", 0)
            or w.get("phase") != r["stage"]
        ):
            w["last_checked_at"] = time.time()
            w["phase"] = r["stage"]
            w["machine_passed"] = r["passed"]
            w["machine_audits"] = r.get("audit_passed", 0)
            w["model_error"] = (
                flash.get("error_kind") if flash.get("last_attempt_ok") is False else None
            )
            persist(w)
        return "WAITING_REVIEW_" + str(r["stage"])
    if sig == w.get("last_signal") or (
        sig.startswith("GENUINE_BACKLOG:") and sig in history
    ):
        if sig.startswith("GENUINE_BACKLOG:") and not diagnosis_handoff_signal(r):
            # The same unchanged work queue already failed to advance.
            # Try a new independent *diagnostic* conversation, not another
            # blind restart of the main developer.
            return initiate_diagnosis()
        return "WAITING_REVIEW_SIGNAL_ALREADY_HANDLED"
    # Never resume based on an unverified review; no source/status manipulation.
    # Existing watchdog does bounded start, checks live agent, lock and cooldown.
    state.status = SupervisorStatus.RETRY_BACKOFF.value
    state.stalled_rounds = 0
    state.last_error_message = "独立审核产生可处理的新证据，自动恢复: " + sig[:110]
    mgr.save_state(state)
    review_signal = sig if sig.startswith(REVIEW_SIGNAL_PREFIXES) else None
    disposition = watchdog.maybe_recover(PROJECT, DIR, RUNNER)
    if disposition == "WATCHDOG_24H_RESTART_LIMIT" and review_signal:
        disposition = launch_verified_review_resume(mgr, state, review_signal)
    if disposition in ("WATCHDOG_LAUNCHED", "WATCHDOG_REVIEW_LAUNCHED", "SUPERVISOR_ALIVE"):
        w["last_signal"] = sig
        w["handled_review_signals"] = list(dict.fromkeys(history + [sig]))[-128:]
        w["resumed_at"] = time.time()
        w["phase"] = r["stage"]
        persist(w)
        log("REVIEW_EVENT_RESUMED " + sig + " disposition=" + disposition)
        return "REVIEW_" + disposition
    updated, _ = mgr.load_state()
    if (
        updated.status == SupervisorStatus.RETRY_BACKOFF.value
        and not watchdog._is_supervisor_process(updated.supervisor_pid)
        and not watchdog._held_lock(DIR)
    ):
        updated.status = WAIT
        updated.last_error_message = "等待独立审核；自动恢复请求暂缓: " + disposition
        mgr.save_state(updated)
    log("REVIEW_EVENT_DEFERRED " + sig + " " + disposition)
    return "REVIEW_EVENT_DEFERRED_" + disposition


def resume_after_gui_unlock(mgr: StateManager, state, r: dict, w: dict) -> str:
    """Once per source, resume a verified GUI-lock stall on AC after unlock."""
    if not safe_to_reclassify(mgr, state):
        return "GUI_WAIT_WRITER_UNCERTAIN"
    try:
        path = DIR / "logs/supervisor.log"
        if (
            not state.last_success_at
            or abs(path.stat().st_mtime - float(state.last_success_at)) > 180
        ):
            return "GUI_WAIT_NO_RECENT_STALL_EVIDENCE"
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            stream.seek(max(0, stream.tell() - 16000))
            tail = stream.read().decode("utf8", errors="replace")
        if "ACTION_REQUIRED" not in tail or "CGSSessionScreenIsLocked" not in tail:
            return "GUI_WAIT_NO_LOCK_EVIDENCE"
        power = subprocess.run(
            ["/usr/bin/pmset", "-g", "batt"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        ).stdout
        if "AC Power" not in power:
            return "GUI_WAIT_REQUIRES_AC"
        probe = subprocess.run(
            ["/usr/sbin/ioreg", "-n", "Root", "-d1", "-a"],
            capture_output=True,
            timeout=5,
            check=True,
        ).stdout
        root = plistlib.loads(probe)
        users = root.get("IOConsoleUsers") if isinstance(root, dict) else None
        sessions = (
            [
                u
                for u in users
                if isinstance(u, dict) and u.get("kCGSSessionOnConsoleKey") is True
            ]
            if isinstance(users, list)
            else []
        )
        if (
            len(sessions) != 1
            or sessions[0].get("kCGSessionLoginDoneKey") is not True
            or sessions[0].get("kCGSSessionUserIDKey") != os.getuid()
            or sessions[0].get("CGSSessionScreenIsLocked", False) is not False
        ):
            return "GUI_WAIT_LOCKED_OR_UNKNOWN"
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return "GUI_WAIT_PRECHECK_UNAVAILABLE"
    sig = "GUI_UNLOCK:" + r["source_fingerprint"]
    if w.get("last_gui_unlock_signal") == sig:
        return "GUI_WAIT_SIGNAL_ALREADY_HANDLED"
    state.status = SupervisorStatus.RETRY_BACKOFF.value
    state.stalled_rounds = 0
    state.last_error_message = "GUI 会话解锁且接通电源，尝试恢复原任务"
    mgr.save_state(state)
    disposition = watchdog.maybe_recover(PROJECT, DIR, RUNNER)
    if disposition in ("WATCHDOG_LAUNCHED", "SUPERVISOR_ALIVE"):
        w["last_gui_unlock_signal"] = sig
        w["gui_unlock_resumed_at"] = time.time()
        persist(w)
        log("GUI_UNLOCK_RESUMED " + sig + " " + disposition)
        return "GUI_UNLOCK_" + disposition
    current, corrupt = mgr.load_state()
    if (
        not corrupt
        and current.status == SupervisorStatus.RETRY_BACKOFF.value
        and not watchdog._is_supervisor_process(current.supervisor_pid)
        and not watchdog._held_lock(DIR)
    ):
        current.status = SupervisorStatus.STALLED.value
        current.last_error_message = "GUI 恢复暂缓: " + disposition
        mgr.save_state(current)
    return "GUI_UNLOCK_DEFERRED_" + disposition


def work() -> str:
    mgr = StateManager(DIR)
    state, corrupt = mgr.load_state()
    if corrupt:
        return "STATE_CORRUPT_ACTION_REQUIRED"
    if mgr.stop_flag.exists():
        return "STOP_REQUESTED"
    if mgr.pause_flag.exists():
        return "PAUSE_REQUESTED"
    if state.status not in (WAIT, SupervisorStatus.STALLED.value):
        # All standard recovery rules remain owned by original watchdog.
        return watchdog.maybe_recover(PROJECT, DIR, RUNNER)
    try:
        r = report()
    except ValueError as e:
        if state.status == WAIT:
            log("REVIEW_READINESS_UNAVAILABLE " + str(e))
            return "WAITING_REVIEW_READINESS_UNAVAILABLE"
        return "TERMINAL_STALLED_READINESS_UNAVAILABLE"
    flash = read(FLASH)
    record = read(WATCH)
    if state.status == SupervisorStatus.STALLED.value:
        result = maybe_status_wait(mgr, state, r, flash, record)
        if result == "NO_REVIEW_WAIT_PHASE":
            return resume_after_gui_unlock(mgr, state, r, record)
        if result == "ENTERED_WAITING_REVIEW" and genuine_backlog_signal(r):
            refreshed, _ = mgr.load_state()
            return maybe_resume(mgr, refreshed, r, flash, read(WATCH))
        return result
    if not record.get("baseline"):
        # Failure safe on missing guardian record. Do not invent progress.
        record.update(
            {
                "version": 1,
                "source_fingerprint": r["source_fingerprint"],
                "baseline": {
                    "checked_at": flash.get("checked_at"),
                    "progress_percent": flash.get("progress_percent", 0),
                },
                "phase": r["stage"],
                "entered_at": time.time(),
            }
        )
        persist(record)
        return "WAITING_REVIEW_INITIALIZED"
    return maybe_resume(mgr, state, r, flash, record)


def maintain_overnight_ac_wake() -> str:
    """Keep a user's AC-powered Mac awake across idle review/repair handoffs.

    A separate short-lived caffeinate -s prevents system idle sleep on AC
    without keeping the display awake or changing pmset preferences. Never
    create a permanent assertion, never run on battery, or after explicit
    stop/pause or a machine-confirmed completed release.
    """
    mgr = StateManager(DIR)
    if mgr.stop_flag.exists() or mgr.pause_flag.exists():
        return "WAKE_OPERATOR_STOP"
    state, corrupt = mgr.load_state()
    if corrupt or state.status in ("COMPLETED", "STOPPED", "PAUSED"):
        return "WAKE_NOT_ELIGIBLE"
    try:
        r = report()
        if r.get("release_ready") is True:
            return "WAKE_FINISHED"
        power = subprocess.run(
            ["/usr/bin/pmset", "-g", "batt"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        ).stdout
        if "AC Power" not in power:
            return "WAKE_SKIPPED_NOT_ON_AC"
    except (ValueError, subprocess.SubprocessError, OSError):
        return "WAKE_PRECHECK_UNAVAILABLE"
    previous = read(WAKE_STATE)
    pid = previous.get("pid")
    process = watchdog._process_command(pid)
    if (
        isinstance(pid, int)
        and process
        and "caffeinate" in process
        and "-s" in process
        and "-t 200" in process
    ):
        return "WAKE_ALREADY_ACTIVE"
    try:
        p = subprocess.Popen(
            ["/usr/bin/caffeinate", "-s", "-t", "200"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
        watchdog._write(
            WAKE_STATE,
            {
                "pid": p.pid,
                "started_at": time.time(),
                "reason": "Unbin WP3 live engineering or review recovery, AC only",
                "ttl_seconds": 200,
            },
        )
        return "WAKE_AC_ASSERTED"
    except (OSError, subprocess.SubprocessError) as e:
        log("WAKE_AC_LAUNCH_FAILED " + str(e)[:180])
        return "WAKE_START_FAILED"


def main() -> int:
    DIR.mkdir(parents=True, exist_ok=True)
    fd = os.open(GUARD_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("REVIEW_GUARDIAN_ALREADY_RUNNING")
            return 0
        try:
            result = work()
            # Launchd runs every 90 seconds. Keep a finite 200-second
            # AC-only assertion even if the main agent exits to repair/review.
            try:
                maintain_overnight_ac_wake()
            except Exception as wake_error:
                log("WAKE_CHECK_ERROR " + str(wake_error)[:120])
            print(result)
            return 0
        except Exception as e:
            log("REVIEW_GUARDIAN_ERROR " + type(e).__name__ + " " + str(e)[:250])
            print("REVIEW_GUARDIAN_ERROR")
            return 1
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


if __name__ == "__main__":
    raise SystemExit(main())
