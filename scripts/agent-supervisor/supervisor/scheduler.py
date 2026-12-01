from __future__ import annotations

import random
from typing import Callable, Optional

from .models import ClassificationResult, FailureCategory


class RetryScheduler:
    """Computes safe retry / cooldown delays with exponential backoff, jitter, and caps."""

    def __init__(
        self,
        *,
        network_base_seconds: float = 15.0,
        network_max_seconds: float = 900.0,
        quota_cooldown_schedule: tuple[float, ...] = (300.0, 900.0, 1800.0, 3600.0),
        crash_base_seconds: float = 20.0,
        crash_max_seconds: float = 600.0,
        max_consecutive_failures: int = 8,
        jitter_ratio: float = 0.15,
        rng: Optional[Callable[[], float]] = None,
    ):
        self.network_base_seconds = network_base_seconds
        self.network_max_seconds = network_max_seconds
        self.quota_cooldown_schedule = quota_cooldown_schedule
        self.crash_base_seconds = crash_base_seconds
        self.crash_max_seconds = crash_max_seconds
        self.max_consecutive_failures = max_consecutive_failures
        self.jitter_ratio = jitter_ratio
        self._rng = rng or random.random

    def _with_jitter(self, delay: float) -> float:
        if delay <= 0 or self.jitter_ratio <= 0:
            return max(0.0, delay)
        factor = 1.0 + (self._rng() * 2.0 - 1.0) * self.jitter_ratio
        return max(1.0, round(delay * factor, 2))

    def compute_delay(self, classification: ClassificationResult, consecutive_failures: int) -> Optional[float]:
        """Returns delay in seconds before next attempt, or None if retries must stop."""
        if not classification.should_retry:
            return None

        if classification.category in (FailureCategory.ROUND_DONE, FailureCategory.TEST_FAILURE):
            return 2.0

        if classification.category == FailureCategory.QUOTA_EXHAUSTED:
            if classification.retry_after_seconds is not None and classification.retry_after_seconds > 0:
                return max(60.0, classification.retry_after_seconds)
            idx = min(max(0, consecutive_failures - 1), len(self.quota_cooldown_schedule) - 1)
            return self.quota_cooldown_schedule[idx]

        if consecutive_failures > self.max_consecutive_failures:
            return None

        if classification.category == FailureCategory.NETWORK_TRANSIENT:
            raw = min(self.network_max_seconds, self.network_base_seconds * (2 ** max(0, consecutive_failures - 1)))
            return self._with_jitter(raw)

        if classification.category in (FailureCategory.AGENT_CRASH, FailureCategory.AGENT_TIMEOUT):
            raw = min(self.crash_max_seconds, self.crash_base_seconds * (2 ** max(0, consecutive_failures - 1)))
            return self._with_jitter(raw)

        return None
