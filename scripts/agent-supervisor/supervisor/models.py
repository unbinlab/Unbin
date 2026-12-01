from __future__ import annotations

import dataclasses
from enum import Enum
from typing import Any, Optional


class SupervisorStatus(str, Enum):
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    STOPPED = "STOPPED"
    COMPLETED = "COMPLETED"
    COOLDOWN_QUOTA = "COOLDOWN_QUOTA"
    RETRY_BACKOFF = "RETRY_BACKOFF"
    ACTION_REQUIRED = "ACTION_REQUIRED"
    CONFIG_ERROR = "CONFIG_ERROR"
    STALLED = "STALLED"
    FAILED = "FAILED"


class FailureCategory(str, Enum):
    NONE = "NONE"
    COMPLETED = "COMPLETED"
    ROUND_DONE = "ROUND_DONE"
    USER_STOPPED = "USER_STOPPED"
    NETWORK_TRANSIENT = "NETWORK_TRANSIENT"
    QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"
    AUTH_FAILED = "AUTH_FAILED"
    CONFIG_ERROR = "CONFIG_ERROR"
    AGENT_CRASH = "AGENT_CRASH"
    AGENT_TIMEOUT = "AGENT_TIMEOUT"
    TEST_FAILURE = "TEST_FAILURE"
    RELEASE_BLOCKED = "RELEASE_BLOCKED"


@dataclasses.dataclass
class ClassificationResult:
    category: FailureCategory
    reason: str
    retry_after_seconds: Optional[float] = None
    should_retry: bool = False
    is_fatal: bool = False


@dataclasses.dataclass
class SupervisorState:
    status: str = SupervisorStatus.IDLE.value
    current_task: str = ""
    ralph_round: int = 0
    agent_pid: Optional[int] = None
    supervisor_pid: Optional[int] = None
    model_name: str = "CLI 默认模型"
    last_success_at: Optional[float] = None
    last_failure_at: Optional[float] = None
    consecutive_failures: int = 0
    total_runtime_seconds: float = 0.0
    total_restarts: int = 0
    next_retry_at: Optional[float] = None
    last_test_result: str = "UNKNOWN"
    last_progress_at: Optional[float] = None
    last_progress_signature: str = ""
    stalled_rounds: int = 0
    last_error_category: str = FailureCategory.NONE.value
    last_error_message: str = ""
    current_activity_category: str = ""
    current_activity_started_at: Optional[float] = None
    last_activity_at: Optional[float] = None
    last_activity_summary: str = ""
    last_completed_action: str = ""
    last_completed_at: Optional[float] = None
    last_completed_status: str = ""
    heartbeat_state: str = "IDLE"
    last_output_at: Optional[float] = None
    completion_gate_status: str = ""
    completion_gate_reason: str = ""
    completion_goal_spec_sha256: str = ""
    completion_source_fingerprint: str = ""
    completion_score_percent: Optional[int] = None
    completion_audits_passed: int = 0
    updated_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SupervisorState":
        valid_fields = {f.name for f in dataclasses.fields(cls)}
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)
