from __future__ import annotations

import dataclasses
import datetime
import hashlib
import importlib.util
import json
import os
import time
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Optional


REQUIRED_SCORE_MODEL = "gemini-4-neon-medium"
REQUIRED_SCORE_PERCENT = 100
REQUIRED_AUDIT_COUNT = 3
DEFAULT_MAX_AGE_SECONDS = 86400.0
DEFAULT_GOAL_SPEC_RELPATH = "docs/Unbin_REA_Beyond_Acceptance_20261125.md"
VALID_AUDIT_PASS_VERDICTS = frozenset({"PASS", "READY", "APPROVED"})
FORBIDDEN_LEGACY_MARKERS = frozenset({
    "legacy_release_audit",
    "flash_100",
    "gui_audit_substitute",
    "checklist_only",
})


class CompletionGateStatus(str, Enum):
    PASSED = "PASSED"
    SOURCE_OR_GOAL_UNAVAILABLE = "SOURCE_OR_GOAL_UNAVAILABLE"
    SCORE_MISSING_OR_INVALID = "SCORE_MISSING_OR_INVALID"
    SCORE_BELOW_100 = "SCORE_BELOW_100"
    SCORE_STALE_OR_MISMATCH = "SCORE_STALE_OR_MISMATCH"
    AUDITS_PENDING = "AUDITS_PENDING"
    AUDITS_FAILED_OR_PARTIAL = "AUDITS_FAILED_OR_PARTIAL"


@dataclasses.dataclass
class CompletionGateEvaluation:
    allow_completion: bool
    status: str
    reason: str
    goal_spec_sha256: str = ""
    source_fingerprint: str = ""
    score_percent: Optional[int] = None
    score_model: str = ""
    score_session_id: str = ""
    score_checked_at: str = ""
    audits_passed: int = 0
    audits_required: int = REQUIRED_AUDIT_COUNT
    audit_session_ids: list[str] = dataclasses.field(default_factory=list)
    failed_audit_reasons: list[str] = dataclasses.field(default_factory=list)
    should_trigger_audits: bool = False
    anti_spin_blocked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def compute_file_sha256(path: Path) -> str:
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_repo_source_fingerprint(project_dir: Path) -> str:
    gate_script = project_dir / "scripts" / "self_check_gate.py"
    if not gate_script.is_file():
        return ""
    try:
        spec = importlib.util.spec_from_file_location("_unbin_self_check_gate_fp", str(gate_script))
        if spec is None or spec.loader is None:
            return ""
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fn = getattr(module, "source_fingerprint", None)
        if not callable(fn):
            return ""
        fp = fn()
        if isinstance(fp, str) and len(fp) >= 12 and fp != "unknown":
            return fp
    except Exception:
        return ""
    return ""


def _parse_iso_timestamp(value: Any) -> Optional[float]:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class LongTermCompletionGate:
    """Fail-closed completion gate for long-term autonomous development.

    Enforces:
    1. Independent Gemini 4 Neon Medium evaluation scoring 100/100 bound to the
       exact current goal specification SHA-256, current source fingerprint,
       non-empty session ID, and fresh timestamp.
    2. Three distinct independent final review sessions bound to the exact same
       goal specification SHA-256 and source fingerprint, each with explicit PASS.
    3. Strict rejection of legacy release Flash/20-item/GUI audits or checklist-only
       completion.
    4. Anti-spin tracking so failed/partial audits for an unchanged
       (source_fingerprint, goal_spec_sha256) pair do not loop audits and instead
       return control to development with concrete blocker reasons.
    """

    def __init__(
        self,
        project_dir: Path,
        state_dir: Path,
        goal_spec_relpath: str = DEFAULT_GOAL_SPEC_RELPATH,
        max_age_seconds: float = DEFAULT_MAX_AGE_SECONDS,
        source_fingerprint_fn: Optional[Callable[[], str]] = None,
        clock: Callable[[], float] = time.time,
    ):
        self.project_dir = Path(project_dir)
        self.state_dir = Path(state_dir)
        self.goal_spec_path = self.project_dir / goal_spec_relpath
        self.max_age_seconds = max_age_seconds
        self._source_fingerprint_fn = source_fingerprint_fn or (
            lambda: compute_repo_source_fingerprint(self.project_dir)
        )
        self._clock = clock

    @property
    def score_file(self) -> Path:
        return self.state_dir / "goal-assessment.json"

    @property
    def score_session_file(self) -> Path:
        return self.state_dir / "goal-assessment-session.json"

    @property
    def audits_root(self) -> Path:
        return self.state_dir / "long-term-audits"

    def audit_dir_for(self, source_fingerprint: str, goal_spec_sha256: str) -> Path:
        return self.audits_root / f"{source_fingerprint[:16]}--{goal_spec_sha256[:16]}"

    def _read_json(self, path: Path) -> Optional[dict[str, Any]]:
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _resolve_score_session_id(self, score_data: dict[str, Any]) -> str:
        for key in ("session_id", "conversation_id"):
            val = score_data.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        session_doc = self._read_json(self.score_session_file)
        if session_doc:
            for key in ("session_id", "conversation_id"):
                val = session_doc.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
        return ""

    def evaluate(self, now: Optional[float] = None) -> CompletionGateEvaluation:
        ts = self._clock() if now is None else now
        goal_sha = compute_file_sha256(self.goal_spec_path)
        src_fp = self._source_fingerprint_fn() or ""

        if not goal_sha or not src_fp:
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.SOURCE_OR_GOAL_UNAVAILABLE.value,
                reason="无法计算当前目标书哈希或源码指纹，按 fail-closed 禁止结束。",
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
            )

        score_data = self._read_json(self.score_file)
        if not score_data:
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.SCORE_MISSING_OR_INVALID.value,
                reason="缺少独立 Gemini 4 Neon Medium 评分记录 (goal-assessment.json)，继续开发。",
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
            )

        score_status = str(score_data.get("status") or "").strip().lower()
        score_model = str(score_data.get("model") or "").strip().lower()
        raw_percent = score_data.get("percent")
        score_percent = raw_percent if isinstance(raw_percent, int) and not isinstance(raw_percent, bool) else None
        score_checked_at = str(score_data.get("checked_at") or "").strip()
        score_session_id = self._resolve_score_session_id(score_data)
        score_goal_sha = str(score_data.get("goal_spec_sha256") or "").strip()
        score_src_fp = str(score_data.get("source_fingerprint") or "").strip()

        if score_status != "ok":
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.SCORE_MISSING_OR_INVALID.value,
                reason=f"独立评分状态无效 ({score_status or 'empty'})，按 fail-closed 禁止结束。",
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
                score_percent=score_percent,
                score_model=score_model,
                score_session_id=score_session_id,
                score_checked_at=score_checked_at,
            )

        if score_model != REQUIRED_SCORE_MODEL:
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.SCORE_MISSING_OR_INVALID.value,
                reason=(
                    f"独立评分模型为 '{score_model or 'unknown'}'，要求 '{REQUIRED_SCORE_MODEL}'；"
                    "禁止复用旧 Flash 100 或其他模型替代。"
                ),
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
                score_percent=score_percent,
                score_model=score_model,
                score_session_id=score_session_id,
                score_checked_at=score_checked_at,
            )

        if score_percent is None or score_percent < REQUIRED_SCORE_PERCENT:
            blocker = str(score_data.get("blocker") or "").strip()
            detail = f"（阻断：{blocker[:160]}）" if blocker else ""
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.SCORE_BELOW_100.value,
                reason=f"独立 Neon Medium 评分为 {score_percent} 分（需 100 分），继续开发{detail}。",
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
                score_percent=score_percent,
                score_model=score_model,
                score_session_id=score_session_id,
                score_checked_at=score_checked_at,
            )

        checked_ts = _parse_iso_timestamp(score_checked_at)
        if checked_ts is None or (ts - checked_ts) > self.max_age_seconds or checked_ts > (ts + 300.0):
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.SCORE_STALE_OR_MISMATCH.value,
                reason="独立 Neon Medium 100 分记录缺少有效时间或已过期，按 fail-closed 禁止结束。",
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
                score_percent=score_percent,
                score_model=score_model,
                score_session_id=score_session_id,
                score_checked_at=score_checked_at,
            )

        if not score_session_id:
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.SCORE_STALE_OR_MISMATCH.value,
                reason="独立 Neon Medium 100 分记录缺少有效会话 ID，按 fail-closed 禁止结束。",
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
                score_percent=score_percent,
                score_model=score_model,
                score_checked_at=score_checked_at,
            )

        if score_goal_sha != goal_sha or score_src_fp != src_fp:
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.SCORE_STALE_OR_MISMATCH.value,
                reason=(
                    "独立 Neon Medium 100 分记录未绑定当前目标书哈希或源码指纹"
                    f"（score_goal={score_goal_sha[:12] or 'missing'} vs {goal_sha[:12]}, "
                    f"score_fp={score_src_fp[:12] or 'missing'} vs {src_fp[:12]}），按 fail-closed 禁止结束。"
                ),
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
                score_percent=score_percent,
                score_model=score_model,
                score_session_id=score_session_id,
                score_checked_at=score_checked_at,
            )

        # Score is valid 100/100 for exact current goal_spec_sha256 + source_fingerprint.
        # Now evaluate 3 independent final review sessions.
        audit_dir = self.audit_dir_for(src_fp, goal_sha)
        passed_sessions: list[str] = []
        failed_reasons: list[str] = []

        if audit_dir.is_dir():
            for path in sorted(audit_dir.glob("*.json")):
                doc = self._read_json(path)
                if not doc:
                    failed_reasons.append(f"{path.name}: invalid JSON")
                    continue
                source_kind = str(doc.get("source_kind") or "").strip().lower()
                if source_kind in FORBIDDEN_LEGACY_MARKERS:
                    failed_reasons.append(f"{path.name}: forbidden legacy substitute ({source_kind})")
                    continue
                if doc.get("goal_spec_sha256") != goal_sha or doc.get("source_fingerprint") != src_fp:
                    continue
                audit_ts = _parse_iso_timestamp(doc.get("checked_at"))
                if audit_ts is None or (ts - audit_ts) > self.max_age_seconds or audit_ts > (ts + 300.0):
                    failed_reasons.append(f"{path.name}: expired or invalid timestamp")
                    continue
                session_id = str(doc.get("session_id") or doc.get("conversation_id") or "").strip()
                if not session_id:
                    failed_reasons.append(f"{path.name}: missing session_id")
                    continue
                if session_id == score_session_id:
                    failed_reasons.append(f"{path.name}: audit session reused scoring session {session_id}")
                    continue
                audit_status = str(doc.get("status") or "").strip().lower()
                verdict = str(doc.get("verdict") or "").strip().upper()
                if audit_status != "ok" or verdict not in VALID_AUDIT_PASS_VERDICTS:
                    detail = str(doc.get("reason") or doc.get("summary") or verdict or audit_status).strip()
                    failed_reasons.append(f"{path.name}: {detail[:160]}")
                    continue
                if session_id not in passed_sessions:
                    passed_sessions.append(session_id)

        if failed_reasons:
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.AUDITS_FAILED_OR_PARTIAL.value,
                reason=(
                    f"同一目标书与源码指纹 ({src_fp[:12]}) 的独立终审存在失败或未通过项"
                    f"（通过 {len(passed_sessions)}/{REQUIRED_AUDIT_COUNT}）："
                    f"{'; '.join(failed_reasons[:3])}；停止重复终审，按发现继续开发。"
                ),
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
                score_percent=score_percent,
                score_model=score_model,
                score_session_id=score_session_id,
                score_checked_at=score_checked_at,
                audits_passed=len(passed_sessions),
                audit_session_ids=passed_sessions,
                failed_audit_reasons=failed_reasons,
                should_trigger_audits=False,
                anti_spin_blocked=True,
            )

        if len(passed_sessions) < REQUIRED_AUDIT_COUNT:
            return CompletionGateEvaluation(
                allow_completion=False,
                status=CompletionGateStatus.AUDITS_PENDING.value,
                reason=(
                    f"独立 Neon Medium 已达 100 分，尚需 {REQUIRED_AUDIT_COUNT - len(passed_sessions)} 份"
                    f"不同会话的独立终审明确通过（当前 {len(passed_sessions)}/{REQUIRED_AUDIT_COUNT}）。"
                ),
                goal_spec_sha256=goal_sha,
                source_fingerprint=src_fp,
                score_percent=score_percent,
                score_model=score_model,
                score_session_id=score_session_id,
                score_checked_at=score_checked_at,
                audits_passed=len(passed_sessions),
                audit_session_ids=passed_sessions,
                should_trigger_audits=True,
                anti_spin_blocked=False,
            )

        return CompletionGateEvaluation(
            allow_completion=True,
            status=CompletionGateStatus.PASSED.value,
            reason=(
                f"独立 Neon Medium 100 分且 3 份不同会话终审对同一目标书 ({goal_sha[:12]}) 与"
                f"源码指纹 ({src_fp[:12]}) 均明确通过，允许长期任务正常结束。"
            ),
            goal_spec_sha256=goal_sha,
            source_fingerprint=src_fp,
            score_percent=score_percent,
            score_model=score_model,
            score_session_id=score_session_id,
            score_checked_at=score_checked_at,
            audits_passed=len(passed_sessions),
            audit_session_ids=passed_sessions,
            should_trigger_audits=False,
            anti_spin_blocked=False,
        )

    def record_score(
        self,
        *,
        percent: int,
        session_id: str,
        model: str = REQUIRED_SCORE_MODEL,
        status: str = "ok",
        summary: str = "",
        blocker: str = "",
        checked_at: Optional[str] = None,
        goal_spec_sha256: Optional[str] = None,
        source_fingerprint: Optional[str] = None,
    ) -> Path:
        goal_sha = goal_spec_sha256 if goal_spec_sha256 is not None else compute_file_sha256(self.goal_spec_path)
        src_fp = source_fingerprint if source_fingerprint is not None else (self._source_fingerprint_fn() or "")
        iso_now = checked_at or datetime.datetime.now(datetime.timezone.utc).isoformat()
        payload = {
            "schema_version": "unbin.long-term-score.v1",
            "percent": percent,
            "model": model,
            "status": status,
            "session_id": session_id,
            "goal_spec_sha256": goal_sha,
            "source_fingerprint": src_fp,
            "checked_at": iso_now,
            "summary": summary,
            "blocker": blocker,
        }
        _atomic_write_json(self.score_file, payload)
        return self.score_file

    def record_audit(
        self,
        *,
        audit_index: int,
        session_id: str,
        verdict: str,
        status: str = "ok",
        reason: str = "",
        source_kind: str = "independent_final_review",
        checked_at: Optional[str] = None,
        goal_spec_sha256: Optional[str] = None,
        source_fingerprint: Optional[str] = None,
    ) -> Path:
        goal_sha = goal_spec_sha256 if goal_spec_sha256 is not None else compute_file_sha256(self.goal_spec_path)
        src_fp = source_fingerprint if source_fingerprint is not None else (self._source_fingerprint_fn() or "")
        iso_now = checked_at or datetime.datetime.now(datetime.timezone.utc).isoformat()
        target = self.audit_dir_for(src_fp, goal_sha) / f"audit-{audit_index}.json"
        payload = {
            "schema_version": "unbin.long-term-audit.v1",
            "audit_index": audit_index,
            "session_id": session_id,
            "verdict": verdict,
            "status": status,
            "reason": reason,
            "source_kind": source_kind,
            "goal_spec_sha256": goal_sha,
            "source_fingerprint": src_fp,
            "checked_at": iso_now,
        }
        _atomic_write_json(target, payload)
        return target
