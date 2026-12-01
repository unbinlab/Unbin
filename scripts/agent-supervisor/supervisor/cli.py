from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from .engine import UnbinSupervisor
from .launchd_manager import LaunchdManager
from .lock import is_pid_alive
from .log_manager import LogManager
from .monitor import HEARTBEAT_LABELS_CN, format_duration, sanitize_activity_text
from .state_manager import StateManager

DEFAULT_PROJECT = Path(__file__).resolve().parents[3]
DEFAULT_STATE_DIR = Path.home() / ".local/state/unbin-supervisor"
SUPERVISOR_ROOT = Path(__file__).resolve().parent.parent


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="unbin-supervisor", description="Unbin 72小时级无人值守开发监督器")
    p.add_argument("--project", type=Path, default=DEFAULT_PROJECT, help="目标项目路径")
    p.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR, help="监督器独立状态目录")
    sub = p.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start", help="启动监督循环")
    p_start.add_argument("--max-rounds", type=int, default=0, help="最大轮次（0 表示无限制）")
    p_start.add_argument("--caffeinate", action="store_true", help="运行期间使用 caffeinate 防止空闲睡眠")

    sub.add_parser("stop", help="安全停止监督器（不再自动重启）")
    sub.add_parser("handoff", help="在当前轮次自然结束后安全退出并交由守护服务接续新监督器")
    sub.add_parser("pause", help="暂停监督器（保留状态）")
    sub.add_parser("resume", help="恢复已暂停的监督器")
    sub.add_parser("status", help="查看当前监督器状态")

    p_logs = sub.add_parser("logs", help="查看最近日志")
    p_logs.add_argument("-n", "--lines", type=int, default=50, help="显示行数")

    sub.add_parser("doctor", help="环境与状态只读体检（不启动任务）")
    sub.add_parser("test", help="运行监督器全部自动化测试")

    p_inst = sub.add_parser("install-service", help="安装用户级 launchd 服务（默认不开启开机自启）")
    p_inst.add_argument("--run-at-load", action="store_true", help="允许登录时自动加载")
    sub.add_parser("uninstall-service", help="卸载用户级 launchd 服务")
    return p


def build_status_payload(
    state_mgr: StateManager,
    *,
    now: float | None = None,
    no_heartbeat_threshold: float = 60.0,
) -> dict:
    """Build sanitized, real-time CLI status payload with stale-state detection."""
    current_time = now if now is not None else time.time()
    state, corrupted = state_mgr.load_state()
    payload = state.to_dict()
    payload["state_recovered_from_corrupt"] = corrupted
    payload["total_runtime_formatted"] = format_duration(state.total_runtime_seconds)

    stale_cleared = False
    supervisor_alive = bool(state.supervisor_pid and is_pid_alive(state.supervisor_pid))
    if state.status == "RUNNING" and state.supervisor_pid is not None and not supervisor_alive:
        stale_cleared = True
        payload["current_task"] = ""
        payload["current_activity_category"] = ""
        payload["current_activity_started_at"] = None
        payload["heartbeat_state"] = "NO_HEARTBEAT"

    # Sanitize all displayed activity strings (defense-in-depth)
    for key in ("current_task", "last_activity_summary", "last_completed_action"):
        payload[key] = sanitize_activity_text(str(payload.get(key) or ""), max_len=140)

    # Compute elapsed seconds for active task
    started_at = payload.get("current_activity_started_at")
    if payload.get("current_task") and isinstance(started_at, (int, float)):
        elapsed = max(0.0, current_time - float(started_at))
        payload["current_activity_elapsed_seconds"] = round(elapsed, 1)
        payload["current_activity_elapsed_formatted"] = format_duration(elapsed)
    else:
        payload["current_activity_elapsed_seconds"] = None
        payload["current_activity_elapsed_formatted"] = None

    # Dynamic heartbeat evaluation when RUNNING
    hb = str(payload.get("heartbeat_state") or "IDLE")
    if not stale_cleared and state.status == "RUNNING":
        last_out = state.last_output_at or state.last_activity_at or state.updated_at
        if hb != "WAITING_EXTERNAL" and isinstance(last_out, (int, float)) and last_out > 0:
            if (current_time - float(last_out)) >= no_heartbeat_threshold:
                hb = "NO_HEARTBEAT"
                payload["heartbeat_state"] = hb

    payload["heartbeat_label_cn"] = HEARTBEAT_LABELS_CN.get(hb, hb)
    payload["stale_active_state_cleared"] = stale_cleared
    return payload


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    state_mgr = StateManager(args.state_dir)
    adapter = SUPERVISOR_ROOT / "ralph-safe-adapter.sh"

    if args.command == "start":
        sup = UnbinSupervisor(
            project_dir=args.project,
            state_dir=args.state_dir,
            ralph_command=[str(adapter)],
            use_caffeinate=args.caffeinate,
            max_rounds=args.max_rounds,
        )
        final_state = sup.run()
        return 0 if final_state.status in ("COMPLETED", "STOPPED") else 1

    if args.command == "stop":
        state_mgr.set_stop(True)
        state, _ = state_mgr.load_state()
        if state.supervisor_pid and is_pid_alive(state.supervisor_pid):
            try:
                os.kill(state.supervisor_pid, signal.SIGTERM)
            except OSError:
                pass
        print("已发送安全停止信号（.ralph 状态已保留）。")
        return 0

    if args.command == "handoff":
        state_mgr.set_handoff(True)
        print("已设置轮次边界接续标记，当前轮次自然结束后监督器将安全退出并交由守护服务重新加载。")
        return 0

    if args.command == "pause":
        state_mgr.set_pause(True)
        print("已设置暂停标记，当前轮次结束后将暂停等待。")
        return 0

    if args.command == "resume":
        state_mgr.set_pause(False)
        state_mgr.set_stop(False)
        print("已清除暂停/停止标记。")
        return 0

    if args.command == "status":
        payload = build_status_payload(state_mgr)
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    if args.command == "logs":
        lm = LogManager(state_mgr.logs_dir)
        print(lm.tail(lines=args.lines))
        return 0

    if args.command == "doctor":
        sup = UnbinSupervisor(
            project_dir=args.project,
            state_dir=args.state_dir,
            ralph_command=[str(adapter)],
        )
        report = sup.doctor()
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1

    if args.command == "test":
        tests_dir = SUPERVISOR_ROOT / "tests"
        proc = subprocess.run(
            [sys.executable, "-W", "error", "-m", "unittest", "discover", "-s", str(tests_dir), "-v"],
            cwd=str(SUPERVISOR_ROOT),
        )
        return proc.returncode

    if args.command == "install-service":
        mgr = LaunchdManager(
            supervisor_bin=SUPERVISOR_ROOT / "unbin-supervisor",
            project_dir=args.project,
            state_dir=args.state_dir,
        )
        plist_path = mgr.install(run_at_load=args.run_at_load)
        print(f"已安装用户级 LaunchAgent：{plist_path}（RunAtLoad={args.run_at_load}）")
        return 0

    if args.command == "uninstall-service":
        mgr = LaunchdManager(
            supervisor_bin=SUPERVISOR_ROOT / "unbin-supervisor",
            project_dir=args.project,
            state_dir=args.state_dir,
        )
        removed = mgr.uninstall()
        print("已卸载用户级 LaunchAgent。" if removed else "未检测到已安装的 LaunchAgent。")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
