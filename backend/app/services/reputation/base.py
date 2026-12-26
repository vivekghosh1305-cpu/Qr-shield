"""Shared models, TTL cache, and rate limiter for reputation adapters (Block 6).

Security notes:
- Reputation API keys are loaded strictly from environment variables.
- Never log or expose API keys in API responses.
- All remote reputation responses must be treated as untrusted data.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from enum import StrEnum
from typing import Protocol

from pydantic import BaseModel, Field


class ReputationVerdict(StrEnum):
    """Per-provider reputation lookup verdict."""

    MALICIOUS = "malicious"
    NO_MATCH = "no_match"
    NOT_CONFIGURED = "not_configured"
    UNAVAILABLE = "unavailable"
    RATE_LIMITED = "rate_limited"
    ERROR = "error"


class ProviderResult(BaseModel):
    """Normalized result from a single reputation provider."""

    provider: str
    verdict: ReputationVerdict
    detail: str | None = None
    checked_at: float = Field(default_factory=time.time)
    from_cache: bool = False


class ReputationSummary(BaseModel):
    """Aggregated outcome across all configured reputation adapters."""

    status: str = Field(
        ...,
        description="One of: malicious, no_match, partial, not_configured, unavailable.",
    )
    has_malicious_hit: bool = False
    providers: list[ProviderResult] = Field(default_factory=list)
    note: str = ""


class ReputationProvider(Protocol):
    """Interface implemented by every independent reputation adapter."""

    name: str

    def lookup(self, normalized_url: str) -> ProviderResult:
        """Check a validated, normalized URL and return a `ProviderResult`."""
        ...


class TtlCache:
    """Thread-safe in-memory TTL cache with bounded size."""

    def __init__(self, *, ttl_seconds: float = 300.0, max_entries: int = 512) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._store: dict[str, tuple[float, ProviderResult]] = {}

    def get(self, key: str) -> ProviderResult | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, result = entry
            if now >= expires_at:
                self._store.pop(key, None)
                return None
            return result.model_copy(update={"from_cache": True})

    def set(self, key: str, result: ProviderResult) -> None:
        with self._lock:
            if len(self._store) >= self._max_entries:
                oldest_key = next(iter(self._store))
                self._store.pop(oldest_key, None)
            self._store[key] = (time.monotonic() + self._ttl_seconds, result)


class SimpleRateLimiter:
    """Thread-safe sliding-window rate limiter for outbound provider calls."""

    def __init__(self, *, max_calls: int = 30, period_seconds: float = 60.0) -> None:
        self._max_calls = max_calls
        self._period_seconds = period_seconds
        self._lock = threading.Lock()
        self._timestamps: deque[float] = deque()

    def allow(self) -> bool:
        now = time.monotonic()
        with self._lock:
            while self._timestamps and now - self._timestamps[0] >= self._period_seconds:
                self._timestamps.popleft()
            if len(self._timestamps) >= self._max_calls:
                return False
            self._timestamps.append(now)
            return True
