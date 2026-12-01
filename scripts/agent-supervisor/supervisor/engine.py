from __future__ import annotations

import os
import codecs
import select
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Optional

from .classifier import FailureClassifier
from .completion_gate import DEFAULT_GOAL_SPEC_RELPATH, LongTermCompletionGate
from .lock import ProcessLock, ProcessLockError, find_running_ralph_or_agent, is_pid_alive
from .log_manager import LogManager
from .models import FailureCategory, SupervisorState, SupervisorStatus
from .monitor import ChineseTerminalMonitor
from .scheduler import RetryScheduler
from .stagnation import StagnationDetector
from .state_manager import StateManager


def default_ralph_runner(
    command: list[str],
    cwd: Path,
    env: dict[str, str],
    on_line: Callable[[str], None],
    on_spawn: Callable[[int], None],
    stop_check: Callable[[], bool],
    on_heartbeat: Optional[Callable[[float, float], None]] = None,
) -> tuple[int, str]:
    """Capture bounded output, detect silent/wall hangs and stop whole process tree.

    The Ralph CLI invokes an agent which may spawn grandchildren.  A normal
    proc.terminate() or read-for-line can block forever if a child retains the
    stdout pipe.  Run the adapter in its own process group, poll output and
    stop requests, and escalate TERM -> KILL after the grace period.
    No project files or Ralph state are deleted here.
    """
    idle_timeout = max(5.0, float(env.get("UNBIN_AGENT_IDLE_TIMEOUT_SECONDS", "2700")))
    wall_timeout = max(idle_timeout, float(env.get("UNBIN_AGENT_WALL_TIMEOUT_SECONDS", "14400")))
    term_grace = max(0.2, float(env.get("UNBIN_AGENT_TERMINATION_GRACE_SECONDS", "8")))
    heartbeat_interval = max(1.0, float(env.get("UNBIN_HEARTBEAT_INTERVAL_SECONDS", "15")))
    max_output = 256 * 1024
    proc = subprocess.Popen(
        command, cwd=str(cwd), env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, bufsize=0, start_new_session=True,
    )
    on_spawn(proc.pid)
    start = last_output = last_heartbeat = time.monotonic()
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    pending = ""
    text_tail = ""
    timed_out = False
    stopped = False

    def write_text(value: str, *, flush: bool = False) -> None:
        nonlocal pending, text_tail
        if not value and not flush:
            return
        text_tail = (text_tail + value)[-max_output:]
        pending += value
        if len(pending) > max_output:
            # A malicious/buggy tool can print arbitrarily long text without
            # a newline. Bound memory even in that case, preserving the tail.
            pending = pending[-max_output:]
        while "\n" in pending:
            line, pending = pending.split("\n", 1)
            on_line(line + "\n")
        if flush and pending:
            on_line(pending + "\n")
            pending = ""

    def terminate_tree() -> None:
        """Only signal our own new-session process group; never the main Agent."""
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except PermissionError:
            proc.terminate()
        try:
            proc.wait(timeout=term_grace)
        except subprocess.TimeoutExpired:
            pass
        # Even if the adapter exited, its child may still hold stdout open.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    assert proc.stdout is not None
    try:
        while True:
            now = time.monotonic()
            if stop_check():
                stopped = True
                break
            if now - start > wall_timeout or now - last_output > idle_timeout:
                timed_out = True
                kind = "WALL" if now - start > wall_timeout else "INACTIVITY"
                write_text(f"SUPERVISOR_{kind}_TIMEOUT: elapsed={now-start:.1f}s "
                           f"silent={now-last_output:.1f}s\n")
                break
            if on_heartbeat is not None and (now - last_heartbeat) >= heartbeat_interval:
                last_heartbeat = now
                on_heartbeat(now - start, now - last_output)
            readable, _, _ = select.select([proc.stdout], [], [], 0.5)
            if readable:
                data = os.read(proc.stdout.fileno(), 8192)
                if not data:
                    break
                last_output = time.monotonic()
                write_text(decoder.decode(data))
            elif proc.poll() is not None:
                # A subprocess may exit before its grandchildren close pipes.
                # Keep draining until EOF, but the wall/idle limit still applies.
                continue
        if timed_out or stopped:
            terminate_tree()
        else:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                timed_out = True
                write_text("SUPERVISOR_INACTIVITY_TIMEOUT: process did not exit after pipe close\n")
                terminate_tree()
    except BaseException:
        # A logging exception or unexpected interruption must not leave an
        # invisible agent child modifying the project after its owner dies.
        terminate_tree()
        raise
    finally:
        write_text(decoder.decode(b"", final=True), flush=True)
        proc.stdout.close()
    return (124 if timed_out else proc.returncode), text_tail


class UnbinSupervisor:
    """Independent 72-hour-capable external supervisor for Antigravity CLI & Ralph Wiggum."""

    def __init__(
        self,
        *,
        project_dir: Path,
        state_dir: Path,
        ralph_command: list[str],
        agy_bin: Path = Path.home() / ".local/bin/agy",
        ralph_plugin_dir: Path = Path.home() / ".gemini/config/plugins/ralph-wiggum",
        scheduler: Optional[RetryScheduler] = None,
        stagnation_detector: Optional[StagnationDetector] = None,
        monitor: Optional[ChineseTerminalMonitor] = None,
        runner: Optional[Callable[..., tuple[int, str]]] = None,
        clock: Optional[Callable[[], float]] = None,
        sleeper: Optional[Callable[[float], None]] = None,
        use_caffeinate: bool = False,
        max_rounds: int = 0,
        completion_gate: Optional[LongTermCompletionGate] = None,
        enforce_long_term_completion_gate: Optional[bool] = None,
    ):
        self.project_dir = project_dir
        self.state_dir = state_dir
        self.ralph_command = ralph_command
        self.agy_bin = agy_bin
        self.ralph_plugin_dir = ralph_plugin_dir
        self.state_manager = StateManager(state_dir)
        self.log_manager = LogManager(self.state_manager.logs_dir)
        self.lock = ProcessLock(self.state_manager.lock_file)
        self.scheduler = scheduler or RetryScheduler()
        self.stagnation = stagnation_detector or StagnationDetector(project_dir)
        self.monitor = monitor or ChineseTerminalMonitor()
        self._runner = runner or default_ralph_runner
        self._clock = clock or time.time
        self._sleeper = sleeper or time.sleep
        self.use_caffeinate = use_caffeinate
        self.max_rounds = max_rounds
        if enforce_long_term_completion_gate is None:
            enforce_gate = (
                completion_gate is not None
                or (self.project_dir / DEFAULT_GOAL_SPEC_RELPATH).is_file()
            )
        else:
            enforce_gate = enforce_long_term_completion_gate
        if enforce_gate:
            self._completion_gate: Optional[LongTermCompletionGate] = completion_gate or LongTermCompletionGate(
                project_dir=self.project_dir,
                state_dir=self.state_dir,
                clock=self._clock,
            )
        else:
            self._completion_gate = None

        self._stop_requested = False
        self._handoff_requested = False
        self._caffeinate_proc: Optional[subprocess.Popen] = None

    def _start_caffeinate(self) -> None:
        if not self.use_caffeinate:
            return
        if shutil.which("caffeinate"):
            try:
                self._caffeinate_proc = subprocess.Popen(
                    ["/usr/bin/caffeinate", "-i", "-w", str(os.getpid())],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                self._caffeinate_proc = None

    def _stop_caffeinate(self) -> None:
        if self._caffeinate_proc is not None:
            try:
                self._caffeinate_proc.terminate()
                self._caffeinate_proc.wait(timeout=3)
            except Exception:
                try:
                    self._caffeinate_proc.kill()
                except Exception:
                    pass
            self._caffeinate_proc = None

    def _install_signal_handlers(self) -> None:
        def _handle(signum, _frame):
            # Terminal logout/window close is not the same as an explicit
            # user stop.  Stop the current child safely and allow the
            # independent launchd watchdog to resume the saved iteration.
            if signum == signal.SIGHUP:
                self._handoff_requested = True
            self._stop_requested = True
            self.log_manager.write(f"收到退出信号 {signum}，准备安全停止并保留 .ralph 状态。")

        try:
            signal.signal(signal.SIGINT, _handle)
            signal.signal(signal.SIGTERM, _handle)
            signal.signal(signal.SIGHUP, _handle)
        except ValueError:
            # Not in main thread (e.g. unit test thread)
            pass

    def _ralph_state_exists(self) -> bool:
        return (self.project_dir / ".ralph" / "state.env").is_file()

    def _plan_all_checked(self) -> bool:
        plan_file = self.project_dir / ".ralph" / "fix_plan.md"
        if not plan_file.is_file():
            return False
        try:
            text = plan_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        unchecked = re.findall(r"^\s*[-*]\s+\[\s\]", text, re.M)
        checked = re.findall(r"^\s*[-*]\s+\[[xX]\]", text, re.M)
        return len(checked) > 0 and len(unchecked) == 0

    def doctor(self) -> dict[str, Any]:
        """Read-only environment & health diagnostics. Never starts a development task."""
        checks: dict[str, Any] = {}
        checks["agy_cli_exists"] = self.agy_bin.is_file() and os.access(str(self.agy_bin), os.X_OK)
        checks["ralph_plugin_exists"] = (self.ralph_plugin_dir / "scripts" / "ralph-cli.sh").is_file()
        checks["project_dir_exists"] = self.project_dir.is_dir()
        checks["state_dir_writable"] = os.access(str(self.state_dir), os.W_OK)
        checks["logs_dir_writable"] = os.access(str(self.state_manager.logs_dir), os.W_OK)
        _, corrupted = self.state_manager.load_state()
        checks["state_file_valid"] = not corrupted
        checks["lock_active"] = self.lock.is_locked_by_live_process()
        running_ralph = find_running_ralph_or_agent(self.project_dir)
        checks["duplicate_ralph_processes"] = [{"pid": p, "cmd": c} for p, c in running_ralph]
        checks["ralph_state_present"] = self._ralph_state_exists()
        checks["python_version"] = f"{os.sys.version_info.major}.{os.sys.version_info.minor}.{os.sys.version_info.micro}"
        ok = (
            checks["agy_cli_exists"]
            and checks["ralph_plugin_exists"]
            and checks["project_dir_exists"]
            and checks["state_dir_writable"]
            and checks["logs_dir_writable"]
            and checks["state_file_valid"]
            and len(running_ralph) == 0
        )
        return {"ok": ok, "checks": checks}

    def run(self) -> SupervisorState:
        """Main supervised execution loop. Returns final persisted SupervisorState."""
        # 1. Refuse to start if another Ralph/Agent is already modifying this repo
        existing = find_running_ralph_or_agent(self.project_dir, exclude_pids={os.getpid()})
        if existing:
            raise ProcessLockError(f"检测到已有 Ralph/Agent 进程正在运行，拒绝启动第二实例：{existing}")

        self.lock.acquire()
        self._install_signal_handlers()
        self._start_caffeinate()
        self.state_manager.set_stop(False)

        state, recovered_from_corrupt = self.state_manager.load_state()
        if recovered_from_corrupt:
            self.log_manager.write("检测到损坏的 supervisor_state.json，已备份并安全降级恢复。")

        state.supervisor_pid = os.getpid()
        state.status = SupervisorStatus.RUNNING.value
        self.state_manager.save_state(state, now=self._clock())
        self.monitor.render_header(state)

        rounds_executed = 0
        try:
            while True:
                if self._stop_requested or self.state_manager.is_stopped():
                    if self._handoff_requested and not self.state_manager.is_stopped():
                        state.status = SupervisorStatus.RETRY_BACKOFF.value
                        state.last_error_category = FailureCategory.NETWORK_TRANSIENT.value
                        state.last_error_message = "终端会话关闭，已保存 Ralph 状态；守护服务将接续开发。"
                        self.log_manager.write("SUPERVISOR_TERMINAL_HANDOFF: "+
                                               state.last_error_message)
                    else:
                        state.status = SupervisorStatus.STOPPED.value
                        self.log_manager.write("监督器已按用户请求停止，不再自动重启。")
                    state.agent_pid = None
                    self.state_manager.save_state(state, now=self._clock())
                    break

                if self.state_manager.is_handoff_requested():
                    self.state_manager.set_handoff(False)
                    state.status = SupervisorStatus.RETRY_BACKOFF.value
                    state.agent_pid = None
                    state.current_task = ""
                    state.current_activity_category = ""
                    state.current_activity_started_at = None
                    state.heartbeat_state = "IDLE"
                    state.last_error_category = FailureCategory.NONE.value
                    state.last_error_message = "已按轮次边界接续请求安全退出，等待守护服务重新加载新监督器。"
                    self.log_manager.write("SUPERVISOR_ROUND_BOUNDARY_HANDOFF: " + state.last_error_message)
                    self.state_manager.save_state(state, now=self._clock())
                    break

                if self.state_manager.is_paused():
                    if state.status != SupervisorStatus.PAUSED.value:
                        state.status = SupervisorStatus.PAUSED.value
                        self.state_manager.save_state(state, now=self._clock())
                        self.log_manager.write("监督器已暂停，等待 resume。")
                    self._sleeper(0.5)
                    continue

                if self.max_rounds > 0 and rounds_executed >= self.max_rounds:
                    state.status = SupervisorStatus.STOPPED.value
                    self.state_manager.save_state(state, now=self._clock())
                    break

                # Cross-verify no external Ralph started while sleeping
                external = find_running_ralph_or_agent(self.project_dir, exclude_pids={os.getpid()})
                if external:
                    state.status = SupervisorStatus.ACTION_REQUIRED.value
                    state.last_error_message = f"检测到外部并发 Ralph 进程：{external}"
                    self.state_manager.save_state(state, now=self._clock())
                    self.log_manager.write(state.last_error_message)
                    break

                state.status = SupervisorStatus.RUNNING.value
                state.ralph_round += 1
                rounds_executed += 1
                round_start = self._clock()
                self.state_manager.save_state(state, now=round_start)
                self.state_manager.save_runtime({
                    "supervisor_pid": os.getpid(),
                    "ralph_round": state.ralph_round,
                    "started_at": round_start,
                    "command": self.ralph_command,
                })

                def _clear_active_activity() -> None:
                    state.current_task = ""
                    state.current_activity_category = ""
                    state.current_activity_started_at = None
                    state.heartbeat_state = "IDLE"

                no_heartbeat_threshold = max(
                    5.0,
                    float(os.environ.get("UNBIN_NO_HEARTBEAT_THRESHOLD_SECONDS", "60")),
                )

                def _on_line(line: str) -> None:
                    # Event stream stays structured inside the runner. Display
                    # only real tool events and complete assistant lines in
                    # the persistent log consumed by the user monitor.
                    now = self._clock()
                    visible_lines, event = self.monitor.process_cli_stream_line(line)
                    for visible in visible_lines:
                        self.log_manager.write(visible, timestamp=now)
                    state.last_output_at = now
                    if event is None:
                        return
                    if event.kind == "tool_start":
                        state.current_task = event.summary
                        state.current_activity_category = event.category
                        state.current_activity_started_at = now
                        state.last_activity_at = now
                        state.last_activity_summary = event.summary
                        state.last_progress_at = now
                        state.heartbeat_state = "WAITING_EXTERNAL" if event.waiting_external else "ACTIVE_OUTPUT"
                        self.state_manager.save_state(state, now=now)
                    elif event.kind in ("tool_end", "tool_fail"):
                        state.last_completed_action = event.summary
                        state.last_completed_at = now
                        state.last_completed_status = "FAILED" if event.kind == "tool_fail" else "DONE"
                        state.last_activity_at = now
                        state.last_activity_summary = event.summary
                        state.last_progress_at = now
                        state.current_task = ""
                        state.current_activity_category = ""
                        state.current_activity_started_at = None
                        state.heartbeat_state = "ACTIVE_OUTPUT"
                        self.state_manager.save_state(state, now=now)
                    elif event.kind == "result":
                        state.last_activity_at = now
                        state.last_activity_summary = event.summary
                        state.last_progress_at = now
                        _clear_active_activity()
                        self.state_manager.save_state(state, now=now)
                    elif event.kind in ("init", "assistant", "plain"):
                        state.last_activity_at = now
                        if event.summary:
                            state.last_activity_summary = event.summary
                        if event.waiting_external:
                            state.heartbeat_state = "WAITING_EXTERNAL"
                        elif state.heartbeat_state != "WAITING_EXTERNAL":
                            state.heartbeat_state = "ACTIVE_OUTPUT"
                        self.state_manager.save_state(state, now=now)

                def _on_heartbeat(_elapsed: float, silent_seconds: float) -> None:
                    now = self._clock()
                    if state.heartbeat_state == "WAITING_EXTERNAL":
                        pass
                    elif silent_seconds >= no_heartbeat_threshold:
                        state.heartbeat_state = "NO_HEARTBEAT"
                    else:
                        state.heartbeat_state = "ACTIVE_OUTPUT"
                    self.state_manager.save_state(state, now=now)

                def _on_spawn(pid: int) -> None:
                    now = self._clock()
                    state.agent_pid = pid
                    state.last_output_at = now
                    state.heartbeat_state = "ACTIVE_OUTPUT"
                    self.state_manager.save_state(state, now=now)

                env = os.environ.copy()
                env["RALPH_PROJECT_ROOT"] = str(self.project_dir)

                if self._runner is default_ralph_runner:
                    exit_code, output = self._runner(
                        self.ralph_command,
                        self.project_dir,
                        env,
                        _on_line,
                        _on_spawn,
                        lambda: self._stop_requested or self.state_manager.is_stopped(),
                        on_heartbeat=_on_heartbeat,
                    )
                else:
                    exit_code, output = self._runner(
                        self.ralph_command,
                        self.project_dir,
                        env,
                        _on_line,
                        _on_spawn,
                        lambda: self._stop_requested or self.state_manager.is_stopped(),
                    )

                round_end = self._clock()
                elapsed = max(0.0, round_end - round_start)
                state.total_runtime_seconds += elapsed
                state.agent_pid = None
                _clear_active_activity()

                user_stopped = self._stop_requested or self.state_manager.is_stopped()
                classification = FailureClassifier.classify(
                    exit_code,
                    output,
                    user_stopped=user_stopped,
                    ralph_state_exists=self._ralph_state_exists(),
                    plan_all_checked=self._plan_all_checked(),
                )

                self.state_manager.save_latest_run({
                    "round": state.ralph_round,
                    "exit_code": exit_code,
                    "category": classification.category.value,
                    "reason": classification.reason,
                    "elapsed_seconds": elapsed,
                    "finished_at": round_end,
                })

                if classification.category == FailureCategory.USER_STOPPED:
                    if self._handoff_requested and not self.state_manager.is_stopped():
                        state.status = SupervisorStatus.RETRY_BACKOFF.value
                        state.last_error_category = FailureCategory.NETWORK_TRANSIENT.value
                        state.last_error_message = "终端会话关闭，已保存 Ralph 状态；守护服务将接续开发。"
                        self.log_manager.write("SUPERVISOR_TERMINAL_HANDOFF: "+
                                               state.last_error_message)
                    else:
                        state.status = SupervisorStatus.STOPPED.value
                        state.last_error_category = FailureCategory.USER_STOPPED.value
                        state.last_error_message = classification.reason
                    self.state_manager.save_state(state, now=round_end)
                    break

                if classification.category == FailureCategory.COMPLETED:
                    if self._completion_gate is not None:
                        gate_eval = self._completion_gate.evaluate(now=round_end)
                        state.completion_gate_status = gate_eval.status
                        state.completion_gate_reason = gate_eval.reason
                        state.completion_goal_spec_sha256 = gate_eval.goal_spec_sha256
                        state.completion_source_fingerprint = gate_eval.source_fingerprint
                        state.completion_score_percent = gate_eval.score_percent
                        state.completion_audits_passed = gate_eval.audits_passed
                        if not gate_eval.allow_completion:
                            state.last_success_at = round_end
                            state.consecutive_failures = 0
                            state.last_test_result = "PASS"
                            state.last_error_category = FailureCategory.RELEASE_BLOCKED.value
                            state.last_error_message = gate_eval.reason
                            self.log_manager.write(
                                "【审查】 LONG_TERM_COMPLETION_BLOCKED: " + gate_eval.reason,
                                timestamp=round_end,
                            )
                            self.state_manager.save_state(state, now=round_end)
                            if self.state_manager.is_handoff_requested():
                                self.state_manager.set_handoff(False)
                                state.status = SupervisorStatus.RETRY_BACKOFF.value
                                state.agent_pid = None
                                state.current_task = ""
                                state.current_activity_category = ""
                                state.current_activity_started_at = None
                                state.heartbeat_state = "IDLE"
                                self.state_manager.save_state(state, now=round_end)
                                break
                            delay = self.scheduler.compute_delay(classification, 0) or 1.0
                            self._sleeper(delay)
                            continue
                    state.status = SupervisorStatus.COMPLETED.value
                    state.last_success_at = round_end
                    state.consecutive_failures = 0
                    state.last_test_result = "PASS"
                    state.last_error_category = FailureCategory.NONE.value
                    state.last_error_message = ""
                    self.state_manager.save_state(state, now=round_end)
                    self.log_manager.write("Ralph 任务已全部完成并通过长期目标门禁验收，监督器正常结束。")
                    break

                if classification.category in (FailureCategory.ROUND_DONE, FailureCategory.TEST_FAILURE):
                    state.last_success_at = round_end
                    state.consecutive_failures = 0
                    if classification.category == FailureCategory.ROUND_DONE:
                        state.last_error_category = FailureCategory.NONE.value
                        state.last_error_message = ""
                    state.last_test_result = "FAIL" if classification.category == FailureCategory.TEST_FAILURE else "PASS"
                    sig = self.stagnation.compute_signature(
                        test_result=state.last_test_result,
                        extra_evidence=str(exit_code),
                    )
                    is_stalled, stalled_count = self.stagnation.evaluate(
                        state.last_progress_signature, sig, state.stalled_rounds
                    )
                    state.stalled_rounds = stalled_count
                    if stalled_count == 0:
                        state.last_progress_at = round_end
                        state.last_progress_signature = sig
                    if is_stalled:
                        state.status = SupervisorStatus.STALLED.value
                        state.last_error_message = f"连续 {stalled_count} 轮未检测到代码、计划或测试进展，已自动暂停。"
                        self.state_manager.save_state(state, now=round_end)
                        self.log_manager.write(state.last_error_message, timestamp=round_end)
                        break

                    self.state_manager.save_state(state, now=round_end)
                    if self.state_manager.is_handoff_requested():
                        self.state_manager.set_handoff(False)
                        state.status = SupervisorStatus.RETRY_BACKOFF.value
                        state.agent_pid = None
                        state.current_task = ""
                        state.current_activity_category = ""
                        state.current_activity_started_at = None
                        state.heartbeat_state = "IDLE"
                        state.last_error_category = FailureCategory.NONE.value
                        state.last_error_message = "已按轮次边界接续请求安全退出，等待守护服务重新加载新监督器。"
                        self.log_manager.write("SUPERVISOR_ROUND_BOUNDARY_HANDOFF: " + state.last_error_message, timestamp=round_end)
                        self.state_manager.save_state(state, now=round_end)
                        break
                    self.monitor.render_round_separator(state.ralph_round + 1)
                    delay = self.scheduler.compute_delay(classification, 0) or 1.0
                    self._sleeper(delay)
                    continue

                # Failure path: AUTH / CONFIG / QUOTA / NETWORK / AGENT_CRASH
                state.last_failure_at = round_end
                state.consecutive_failures += 1
                state.last_error_category = classification.category.value
                state.last_error_message = classification.reason
                self.state_manager.append_failure({
                    "timestamp": round_end,
                    "round": state.ralph_round,
                    "exit_code": exit_code,
                    "category": classification.category.value,
                    "reason": classification.reason,
                    "consecutive_failures": state.consecutive_failures,
                })

                if classification.category == FailureCategory.RELEASE_BLOCKED:
                    state.status = SupervisorStatus.ACTION_REQUIRED.value
                    state.last_error_category = FailureCategory.RELEASE_BLOCKED.value
                    state.last_error_message = classification.reason
                    self.state_manager.save_state(state, now=round_end)
                    self.log_manager.write("RELEASE_GATE_BLOCKED: "+classification.reason)
                    break

                if classification.category == FailureCategory.AUTH_FAILED:
                    state.status = SupervisorStatus.ACTION_REQUIRED.value
                    self.monitor.render_failure_banner(classification.category, classification.reason)
                    self.state_manager.save_state(state, now=round_end)
                    break

                if classification.category == FailureCategory.CONFIG_ERROR:
                    state.status = SupervisorStatus.CONFIG_ERROR.value
                    self.monitor.render_failure_banner(classification.category, classification.reason)
                    self.state_manager.save_state(state, now=round_end)
                    break

                delay = self.scheduler.compute_delay(classification, state.consecutive_failures)
                if delay is None:
                    state.status = SupervisorStatus.FAILED.value
                    state.last_error_message = f"连续失败达到上限（{state.consecutive_failures} 次），已停止自动重启。"
                    self.monitor.render_failure_banner(classification.category, state.last_error_message)
                    self.state_manager.save_state(state, now=round_end)
                    break

                state.total_restarts += 1
                state.next_retry_at = round_end + delay
                state.status = (
                    SupervisorStatus.COOLDOWN_QUOTA.value
                    if classification.category == FailureCategory.QUOTA_EXHAUSTED
                    else SupervisorStatus.RETRY_BACKOFF.value
                )
                self.monitor.render_failure_banner(classification.category, classification.reason, delay_seconds=delay)
                self.state_manager.save_state(state, now=round_end)
                self._sleeper(delay)
                state.next_retry_at = None

        finally:
            self._stop_caffeinate()
            self.lock.release()

        return state
