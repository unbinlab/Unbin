from __future__ import annotations

import re
from typing import Optional

from .models import ClassificationResult, FailureCategory


class FailureClassifier:
    """Structured classifier distinguishing normal completion, round transitions,
    test failures, network transients, quota limits, auth failures, config errors, and crashes."""

    _QUOTA_PATTERNS = [
        re.compile(r"quota\s+exhausted", re.I),
        re.compile(r"resource[_\s]+exhausted", re.I),
        re.compile(r"rate[_\s]+limit", re.I),
        re.compile(r"usage[_\s]+limit", re.I),
        re.compile(r"too many requests|http\s*429|\b429\b", re.I),
        re.compile(r"model\s+quota|credit\s+exhausted|daily\s+limit", re.I),
    ]

    _AUTH_PATTERNS = [
        re.compile(r"http\s*401|\b401\s+unauthorized\b", re.I),
        re.compile(r"token\s+expired|invalid\s+credentials|not\s+authenticated", re.I),
        re.compile(r"please\s+log\s*in|re-?authenticate|permission\s+revoked|auth\s+failed", re.I),
    ]

    _CONFIG_PATTERNS = [
        re.compile(r"is not available for this account", re.I),
        re.compile(r"unknown\s+option|unrecognized\s+arguments|invalid\s+option", re.I),
        re.compile(r"command\s+not\s+found|no\s+such\s+file\s+or\s+directory", re.I),
        re.compile(r"ralph\s+loop\s+not\s+initialized", re.I),
        re.compile(r"missing\s+required\s+file|plugin\s+missing", re.I),
    ]

    _NETWORK_PATTERNS = [
        # Antigravity/Gemini sometimes returns no session token before any
        # agent work starts.  It is a transient backend handshake failure,
        # not evidence of a broken project or crashed agent code.
        re.compile(r"failed to start conversation.*empty conversation id", re.I | re.S),
        re.compile(r"backend returned an empty conversation id", re.I),
        re.compile(r"dns\s+fail|name\s+or\s+service\s+not\s+known|nodename\s+nor\s+servname", re.I),
        re.compile(r"connection\s+timed?\s*out|read\s+timed?\s*out|etimedout", re.I),
        re.compile(r"connection\s+reset|econnreset|broken\s+pipe|network\s+is\s+unreachable", re.I),
        re.compile(r"http\s*(502|503|504)|bad\s+gateway|service\s+unavailable|gateway\s+timeout", re.I),
        re.compile(r"tls\s+handshake\s+timeout|temporary\s+failure\s+in\s+name\s+resolution", re.I),
    ]

    _RETRY_AFTER_PATTERNS = [
        re.compile(r"retry[-_\s]+after[:=\s]+(\d+(?:\.\d+)?)\s*(s|sec|seconds|m|min|minutes|h|hours)?", re.I),
        re.compile(r"try\s+again\s+in\s+(\d+(?:\.\d+)?)\s*(s|sec|seconds|m|min|minutes|h|hours)", re.I),
        re.compile(r"resets?\s+in\s+(\d+(?:\.\d+)?)\s*(s|sec|seconds|m|min|minutes|h|hours)", re.I),
    ]

    @classmethod
    def extract_retry_after(cls, text: str) -> Optional[float]:
        for pat in cls._RETRY_AFTER_PATTERNS:
            m = pat.search(text)
            if m:
                val = float(m.group(1))
                unit = (m.group(2) or "s").lower()
                if unit.startswith("m"):
                    return val * 60.0
                if unit.startswith("h"):
                    return val * 3600.0
                return val
        return None

    @classmethod
    def classify(
        cls,
        exit_code: int,
        output_text: str,
        *,
        user_stopped: bool = False,
        ralph_state_exists: bool = False,
        plan_all_checked: bool = False,
    ) -> ClassificationResult:
        if user_stopped:
            return ClassificationResult(
                category=FailureCategory.USER_STOPPED,
                reason="用户主动停止监督器",
                should_retry=False,
                is_fatal=False,
            )

        # Normal Ralph completion: exit 0 AND (plan verified complete OR Ralph finished cleanly)
        if exit_code == 0:
            if plan_all_checked or not ralph_state_exists or "Ralph loop finished successfully" in output_text:
                return ClassificationResult(
                    category=FailureCategory.COMPLETED,
                    reason="Ralph 任务已全部完成并通过验收",
                    should_retry=False,
                    is_fatal=False,
                )
            return ClassificationResult(
                category=FailureCategory.ROUND_DONE,
                reason="本轮正常结束，任务仍未全部完成，继续下一轮",
                should_retry=True,
                is_fatal=False,
            )

        if exit_code == 7 and "RELEASE_GATE_BLOCKED" in output_text:
            return ClassificationResult(
                category=FailureCategory.RELEASE_BLOCKED,
                reason="发布终止门禁未满足：Flash 100%、20项证据、Neon三审或新阶段24小时条件不完整；等待实质任务或用户授权。",
                should_retry=False,
                is_fatal=False,
            )

        # Exit 124 comes from the Supervisor runner's enforced watchdog.
        # Its captured stdout may contain ordinary task text such as
        # "no such file or directory", "rate limit" or "unknown option".
        # Such incidental text must not turn a real inactivity timeout into
        # a fatal configuration/authorization/quota failure.
        if exit_code == 124 and re.search(
            r"SUPERVISOR_(?:INACTIVITY|WALL)_TIMEOUT",output_text):
            return ClassificationResult(
                category=FailureCategory.AGENT_TIMEOUT,
                reason="单轮 Agent 无输出或运行时间超过安全阈值，已清理该轮子进程并保留 Ralph 状态。",
                should_retry=True,is_fatal=False,
            )

        # Check specific error categories in priority order: AUTH -> CONFIG -> QUOTA -> NETWORK
        for pat in cls._AUTH_PATTERNS:
            if pat.search(output_text):
                return ClassificationResult(
                    category=FailureCategory.AUTH_FAILED,
                    reason="身份验证失败或登录态已过期，需人工重新登录",
                    should_retry=False,
                    is_fatal=True,
                )

        if exit_code == 2:
            return ClassificationResult(
                category=FailureCategory.CONFIG_ERROR,
                reason="参数或命令用法错误（退出码 2）",
                should_retry=False,
                is_fatal=True,
            )

        for pat in cls._CONFIG_PATTERNS:
            if pat.search(output_text):
                return ClassificationResult(
                    category=FailureCategory.CONFIG_ERROR,
                    reason="CLI 参数不受支持或运行环境配置缺失",
                    should_retry=False,
                    is_fatal=True,
                )

        for pat in cls._QUOTA_PATTERNS:
            if pat.search(output_text):
                retry_after = cls.extract_retry_after(output_text)
                return ClassificationResult(
                    category=FailureCategory.QUOTA_EXHAUSTED,
                    reason="模型调用额度受限或触发速率限制",
                    retry_after_seconds=retry_after,
                    should_retry=True,
                    is_fatal=False,
                )

        for pat in cls._NETWORK_PATTERNS:
            if pat.search(output_text):
                return ClassificationResult(
                    category=FailureCategory.NETWORK_TRANSIENT,
                    reason="网络暂时不可用或上游连接超时",
                    should_retry=True,
                    is_fatal=False,
                )

        # Exit code 4 from Ralph = iteration limit reached (not a crash)
        if exit_code == 4:
            return ClassificationResult(
                category=FailureCategory.ROUND_DONE,
                reason="达到单次 Ralph 最大轮次限制，进入下一调度周期",
                should_retry=True,
                is_fatal=False,
            )

        # Exit code 3 = precondition failed (e.g. another ralph already running or missing .ralph)
        if exit_code == 3:
            return ClassificationResult(
                category=FailureCategory.CONFIG_ERROR,
                reason="前置条件未满足（Ralph 未初始化或已有运行实例）",
                should_retry=False,
                is_fatal=True,
            )

        # Test failure during active development: if Ralph state still exists and output indicates test failure
        if ralph_state_exists and re.search(r"(test\s+failed|tests?\s+failed|xctest.*failed|assertion\s+failed)", output_text, re.I):
            return ClassificationResult(
                category=FailureCategory.TEST_FAILURE,
                reason="开发任务中的测试失败，交由 Ralph 下一轮继续修复",
                should_retry=True,
                is_fatal=False,
            )

        # Default: Agent / subprocess crash or stream interruption
        return ClassificationResult(
            category=FailureCategory.AGENT_CRASH,
            reason=f"Agent 或子进程异常退出（退出码 {exit_code}）",
            should_retry=True,
            is_fatal=False,
        )
