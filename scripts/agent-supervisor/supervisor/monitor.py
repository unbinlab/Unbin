from __future__ import annotations

import dataclasses
import datetime as dt
import io
import json
import re
import sys
from typing import Optional, TextIO

from .log_manager import LogManager
from .models import FailureCategory, SupervisorState

TOOL_NAMES_CN = {
    "view_file": "读取文件",
    "read_file": "读取文件",
    "list_dir": "浏览目录",
    "grep_search": "搜索代码",
    "find_by_name": "查找文件",
    "run_command": "执行命令",
    "write_to_file": "写入文件",
    "write_file": "写入文件",
    "replace_file_content": "修改代码",
    "edit_file": "编辑文件",
    "multi_replace_file_content": "批量修改",
    "search_web": "查询网络",
    "call_mcp_tool": "调用扩展工具",
    "invoke_subagent": "启动子代理",
}

STATUS_LABELS_CN = {
    "IDLE": "空闲待命",
    "RUNNING": "正在开发",
    "PAUSED": "已暂停",
    "STOPPED": "已停止",
    "COMPLETED": "全部完成",
    "COOLDOWN_QUOTA": "额度冷却中",
    "RETRY_BACKOFF": "等待退避重试",
    "ACTION_REQUIRED": "需要人工处理",
    "CONFIG_ERROR": "配置或参数错误",
    "STALLED": "连续无进展已暂停",
    "FAILED": "异常停止",
}


HEARTBEAT_LABELS_CN = {
    "IDLE": "空闲",
    "ACTIVE_OUTPUT": "仍在输出",
    "WAITING_EXTERNAL": "等待桌面/外部操作",
    "NO_HEARTBEAT": "无心跳",
}

_EXTRA_SECRET_PATTERNS = [
    (re.compile(r"(?i)(--?(?:api[_-]?key|token|secret|password|auth(?:orization)?)\s*[= ]\s*)([^\s\"'&]+)"), r"\1***"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "***"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"), "***"),
    (re.compile(r"\b(?:[0-9a-fA-F]{64,}|[A-Za-z0-9+/]{64,}={0,2})\b"), "<redacted-blob>"),
]

_REVIEW_AUDIT_PATTERNS = re.compile(
    r"(?:release_readiness\.py|release_audit_gate_adapter\.py|release-item-\d+|"
    r"release-readiness-finalization|item130|item131|item141|item142|"
    r"check_bundled_resources_privacy|verify_full_regression_summary|"
    r"unbin-review-guardian|neon[-_ ]?(?:high|audit|verdict)|flash[-_ ]?(?:100|audit)|"
    r"审查|发布审计|终审)",
    re.IGNORECASE,
)

_WAITING_EXTERNAL_PATTERNS = re.compile(
    r"(?:item131|item141|item142|WAIT_FLASH|NEON_HIGH_FINAL|等待桌面|等待外部|gui[-_ ]audit)",
    re.IGNORECASE,
)


def sanitize_activity_text(text: str, max_len: int = 140) -> str:
    """Sanitize tool/gate summaries for persistent status & terminal display.

    Redacts secrets, tokens, auth flags, long hex/base64 binary blobs, and
    control characters. Never preserves raw multiline payloads.
    """
    if not text:
        return ""
    cleaned = text.replace("\r", " ").replace("\n", " ")
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", cleaned)
    cleaned = LogManager.redact(cleaned)
    for pat, repl in _EXTRA_SECRET_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 1].rstrip() + "…"
    return cleaned


def is_review_or_audit_activity(text: str) -> bool:
    return bool(_REVIEW_AUDIT_PATTERNS.search(text or ""))


def is_waiting_external_activity(text: str) -> bool:
    return bool(_WAITING_EXTERNAL_PATTERNS.search(text or ""))


@dataclasses.dataclass
class ActivityEvent:
    kind: str  # tool_start | tool_end | tool_fail | assistant | result | init | plain
    category: str  # review | dev
    summary: str
    tool_name: str = ""
    step_index: Optional[int] = None
    duration_seconds: Optional[float] = None
    waiting_external: bool = False


def format_duration(seconds: float) -> str:
    s = max(0, int(seconds))
    return f"{s // 3600:02d}:{(s % 3600) // 60:02d}:{s % 60:02d}"


class ChineseTerminalMonitor:
    """Real-time Chinese terminal monitor driven strictly by real stream-json or process events."""

    def __init__(self, stream: Optional[TextIO] = None):
        self.stream = stream or sys.stdout
        self._cli_response_remainder = ""
        self._cli_tool_steps: dict[int, tuple[str, str, str]] = {}

    def _clock(self) -> str:
        return dt.datetime.now().strftime("%H:%M:%S")

    def _emit(self, line: str) -> None:
        self.stream.write(LogManager.redact(line) + "\n")
        self.stream.flush()

    def render_header(self, state: SupervisorState) -> None:
        status_cn = STATUS_LABELS_CN.get(state.status, state.status)
        self._emit("")
        self._emit("UNBIN  |  长期自主开发监督器")
        self._emit("────────────────────────────────────")
        self._emit(f"运行状态       {status_cn}")
        self._emit(f"开发轮次       {state.ralph_round}")
        self._emit(f"累计运行       {format_duration(state.total_runtime_seconds)}")
        self._emit(f"当前模型       {state.model_name}")
        self._emit(f"进程状态       {'正常' if state.status == 'RUNNING' else status_cn}")
        self._emit(f"最近验证       {state.last_test_result}")
        self._emit("────────────────────────────────────")

    def render_round_separator(self, next_round: int) -> None:
        self._emit("────────────────────────────────────")
        self._emit("本轮完成，正在切换下一轮")
        self._emit("────────────────────────────────────")
        self._emit(f"第 {next_round} 轮 · 已启动")

    def render_failure_banner(self, category: FailureCategory, reason: str, delay_seconds: Optional[float] = None) -> None:
        if category == FailureCategory.NETWORK_TRANSIENT:
            self._emit(f"[网络异常] {reason}")
            if delay_seconds is not None:
                self._emit(f"[自动恢复] {int(delay_seconds)} 秒后重试")
            self._emit("[任务保护] 已保存开发状态")
        elif category == FailureCategory.QUOTA_EXHAUSTED:
            self._emit(f"[额度限制] {reason}")
            if delay_seconds is not None:
                self._emit(f"[暂停运行] 等待 {int(delay_seconds)} 秒后恢复")
            else:
                self._emit("[暂停运行] 等待允许的恢复时间")
            self._emit("[代码保护] 当前任务保持不变")
        elif category == FailureCategory.AUTH_FAILED:
            self._emit(f"[身份验证] {reason}")
            self._emit("[需要处理] 已暂停自动重试，请重新登录后执行 resume")
        elif category == FailureCategory.CONFIG_ERROR:
            self._emit(f"[配置错误] {reason}")
            self._emit("[已停止] 禁止无限重试，请运行 unbin-supervisor doctor 排查")
        else:
            self._emit(f"[运行异常] {reason}")
            if delay_seconds is not None:
                self._emit(f"[自动恢复] {int(delay_seconds)} 秒后尝试恢复")

    def format_cli_stream_line(self, raw_line: str) -> list[str]:
        """Render actual agy NDJSON to concise, human-readable development log."""
        lines, _ = self.process_cli_stream_line(raw_line)
        return lines

    def process_cli_stream_line(self, raw_line: str) -> tuple[list[str], Optional[ActivityEvent]]:
        """Render actual agy NDJSON to concise, human-readable development log
        and return a sanitized structured ActivityEvent for persistent status.

        This CLI emits {event:"step_update", step_update:{...}}, NOT the
        earlier imaginary top-level tool_use event shape. Only model-visible
        assistant text and real tool events are displayed; no thinking data,
        full tool outputs, conversation credentials or untrusted raw JSON.
        Plain-text adapter errors and iteration markers remain visible.
        """
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            return [], None
        if not line.lstrip().startswith("{"):
            sanitized = sanitize_activity_text(line, max_len=140)
            cat = "review" if is_review_or_audit_activity(line) else "dev"
            prefix = "【审查】 " if cat == "review" else ""
            ev = ActivityEvent(
                kind="plain",
                category=cat,
                summary=sanitized,
                waiting_external=is_waiting_external_activity(line),
            )
            return [f"{prefix}{line}" if prefix and not line.startswith("【审查】") else line], ev
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            return [line], None
        if not isinstance(obj, dict) or "event" not in obj:
            return [line], None
        kind = obj.get("event")
        if kind == "init":
            info = obj.get("init") or {}
            model = (info.get("model") if isinstance(info, dict) else None) or "CLI 默认模型"
            model_safe = sanitize_activity_text(str(model), max_len=60)
            return [f"{self._clock()}  ──── 会话已建立 · {model_safe} ────"], ActivityEvent(
                kind="init",
                category="dev",
                summary=f"会话已建立 · {model_safe}",
            )
        if kind == "result":
            result = obj.get("result") or {}
            if not isinstance(result, dict):
                return [], None
            status = str(result.get("status") or "UNKNOWN")
            duration = result.get("duration_seconds")
            usage = result.get("usage") or {}
            count = usage.get("total_tokens") if isinstance(usage, dict) else None
            extras = []
            if isinstance(duration, (int, float)):
                extras.append(f"耗时 {duration:.1f}s")
            if isinstance(count, (int, float)):
                extras.append(f"Tokens {int(count)}")
            detail = " · ".join(extras)
            summary = f"本轮结束 · {status}" + (f" · {detail}" if detail else "")
            return [
                f"{self._clock()}  {'✓' if status == 'SUCCESS' else '✗'} {summary}"
            ], ActivityEvent(
                kind="result",
                category="dev",
                summary=sanitize_activity_text(summary, max_len=140),
                duration_seconds=float(duration) if isinstance(duration, (int, float)) else None,
            )
        if kind != "step_update":
            return [], None
        update = obj.get("step_update")
        if not isinstance(update, dict):
            return [], None
        step_type = str(update.get("step_type") or "")
        state = str(update.get("state") or "").upper()
        if step_type == "tool":
            name = str(update.get("tool_name") or "tool")[:64]
            cn = TOOL_NAMES_CN.get(name, name)
            info = update.get("tool_info") or {}
            if not isinstance(info, dict):
                info = {}
            params = info.get("parameters") or {}
            if not isinstance(params, dict):
                params = {}
            idx = update.get("step_index")
            raw_desc = ""
            for key in (
                "Path", "path", "CommandLine", "Command", "command",
                "query", "SearchQuery", "TargetFile", "target", "Directory",
            ):
                val = params.get(key)
                if isinstance(val, str) and val.strip():
                    raw_desc = val
                    break
            desc = sanitize_activity_text(raw_desc, max_len=140)
            cat = "review" if is_review_or_audit_activity(f"{name} {raw_desc}") else "dev"
            waiting = is_waiting_external_activity(f"{name} {raw_desc}")
            summary = f"{cn} · {desc}" if desc else cn
            summary = sanitize_activity_text(summary, max_len=140)
            prefix = "【审查】 " if cat == "review" else ""
            # Some wrapper tools store their target in a nested payload;
            # intentionally do NOT recursively display arbitrary inputs.
            if state == "ACTIVE":
                if isinstance(idx, int):
                    self._cli_tool_steps[idx] = (cn, summary, cat)
                return [
                    f"{prefix}{self._clock()}  ▶ {cn}" + (f" · {desc}" if desc else "")
                ], ActivityEvent(
                    kind="tool_start",
                    category=cat,
                    summary=summary,
                    tool_name=name,
                    step_index=idx if isinstance(idx, int) else None,
                    waiting_external=waiting,
                )
            if state in ("DONE", "ERROR", "FAILED"):
                if isinstance(idx, int) and idx in self._cli_tool_steps:
                    prev_cn, prev_summary, prev_cat = self._cli_tool_steps.pop(idx)
                    cn = prev_cn
                    if not desc:
                        summary = prev_summary
                    if cat == "dev":
                        cat = prev_cat
                        prefix = "【审查】 " if cat == "review" else ""
                duration = update.get("duration_seconds")
                took = f"  {duration:.1f}s" if isinstance(duration, (int, float)) else ""
                failed = state != "DONE" or bool(info.get("error"))
                return [
                    f"{prefix}{self._clock()}  {'✗ 失败' if failed else '✓ 已返回'} · {cn}{took}"
                ], ActivityEvent(
                    kind="tool_fail" if failed else "tool_end",
                    category=cat,
                    summary=summary,
                    tool_name=name,
                    step_index=idx if isinstance(idx, int) else None,
                    duration_seconds=float(duration) if isinstance(duration, (int, float)) else None,
                )
            return [], None
        if step_type == "agent_response":
            # Tool messages are distinct events. Assistant prose is streamed
            # in tiny chunks which must be joined, not printed per token.
            delta = update.get("text_delta")
            if not isinstance(delta, str):
                return [], None
            self._cli_response_remainder += delta
            result = []
            while "\n" in self._cli_response_remainder:
                content, self._cli_response_remainder = self._cli_response_remainder.split("\n", 1)
                result.append(content[:1200])
            if state in ("DONE", "ERROR", "FAILED"):
                if self._cli_response_remainder:
                    result.append(self._cli_response_remainder[:1200])
                self._cli_response_remainder = ""
            elif len(self._cli_response_remainder) > 8192:
                result.append(self._cli_response_remainder[:1200])
                self._cli_response_remainder = self._cli_response_remainder[1200:]
            ev = None
            if result:
                first_nonempty = next((r for r in result if r.strip()), "")
                if first_nonempty:
                    ev = ActivityEvent(
                        kind="assistant",
                        category="review" if is_review_or_audit_activity(first_nonempty) else "dev",
                        summary=sanitize_activity_text(first_nonempty, max_len=140),
                    )
            return result, ev
        # Ignore agent reasoning, status churn and potentially private events.
        return [], None

    def parse_stream_line(self, raw_line: str) -> Optional[str]:
        """Parses an agy stream-json event line into a concise Chinese status line.
        Never exposes private model reasoning; returns None for noise/empty lines."""
        line = raw_line.strip()
        if not line:
            return None
        if line.startswith("{"):
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                return None
            if not isinstance(ev, dict):
                return None
            ev_type = str(ev.get("event") or ev.get("type") or "").lower()
            # Never print private chain-of-thought / thinking fields
            if ev_type in ("thinking", "reasoning", "thought"):
                return None
            if ev_type in ("tool_use", "tool_call", "tool_start"):
                name = str(ev.get("name") or ev.get("tool") or "tool")
                cn = TOOL_NAMES_CN.get(name, name)
                target = str(ev.get("target") or ev.get("path") or "")
                suffix = f" {target}" if target else ""
                formatted = f"{self._clock()}  [工具] {cn}{suffix}"
                self._emit(formatted)
                return formatted
            if ev_type in ("tool_result", "tool_end"):
                ok = ev.get("ok", True)
                summary = str(ev.get("summary") or ("执行成功" if ok else "执行失败"))
                tag = "[完成]" if ok else "[失败]"
                formatted = f"{self._clock()}  {tag} {summary}"
                self._emit(formatted)
                return formatted
            if ev_type in ("assistant", "message", "status"):
                msg = ev.get("message")
                content = msg.get("content") if isinstance(msg, dict) else ev.get("content")
                if isinstance(content, str) and content.strip():
                    first_line = content.strip().splitlines()[0][:120]
                    formatted = f"{self._clock()}  [分析] {first_line}"
                    self._emit(formatted)
                    return formatted
            if ev_type == "result":
                status = str(ev.get("status") or "done")
                formatted = f"{self._clock()}  [完成] 本轮状态：{status}"
                self._emit(formatted)
                return formatted
            return None

        # Plain text line from Ralph or tests
        if "=== [Iteration" in line:
            formatted = f"{self._clock()}  [轮次] {line}"
            self._emit(formatted)
            return formatted
        return None
