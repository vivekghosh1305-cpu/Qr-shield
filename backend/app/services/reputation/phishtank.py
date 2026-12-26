"""PhishTank reputation lookup adapter (Block 6).

Documentation: https://phishtank.org/developer_info.php
Runs cleanly in `not_configured` mode when no API key is configured.
"""

from __future__ import annotations

import os
from collections.abc import Callable

import httpx

from app.services.reputation.base import (
    ProviderResult,
    ReputationVerdict,
    SimpleRateLimiter,
    TtlCache,
)

PHISHTANK_CHECK_URL = "https://checkurl.phishtank.com/checkurl/"


class PhishTankAdapter:
    """Independent PhishTank URL reputation connector."""

    name = "phishtank"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        timeout_seconds: float = 4.0,
        cache: TtlCache | None = None,
        rate_limiter: SimpleRateLimiter | None = None,
        http_client: httpx.Client | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._api_key = (api_key if api_key is not None else os.getenv("PHISHTANK_API_KEY", "")).strip()
        self._timeout_seconds = timeout_seconds
        self._cache = cache or TtlCache()
        self._rate_limiter = rate_limiter or SimpleRateLimiter(max_calls=20, period_seconds=60.0)
        self._http_client = http_client
        self._clock = clock

    def lookup(self, normalized_url: str) -> ProviderResult:
        if not self._api_key:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.NOT_CONFIGURED,
                detail="PHISHTANK_API_KEY is not configured.",
            )

        cached = self._cache.get(normalized_url)
        if cached is not None:
            return cached

        if not self._rate_limiter.allow():
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.RATE_LIMITED,
                detail="Local rate limit reached for PhishTank lookups.",
            )

        result = self._query_provider(normalized_url)
        if result.verdict in {ReputationVerdict.MALICIOUS, ReputationVerdict.NO_MATCH}:
            self._cache.set(normalized_url, result)
        return result

    def _query_provider(self, normalized_url: str) -> ProviderResult:
        payload = {
            "url": normalized_url,
            "format": "json",
            "app_key": self._api_key,
        }
        try:
            if self._http_client is not None:
                response = self._http_client.post(
                    PHISHTANK_CHECK_URL,
                    data=payload,
                    timeout=self._timeout_seconds,
                )
            else:
                with httpx.Client(timeout=self._timeout_seconds) as client:
                    response = client.post(PHISHTANK_CHECK_URL, data=payload)
        except httpx.TimeoutException:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.UNAVAILABLE,
                detail="PhishTank lookup timed out.",
            )
        except httpx.HTTPError:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.UNAVAILABLE,
                detail="PhishTank service could not be reached.",
            )

        if response.status_code == 429:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.RATE_LIMITED,
                detail="PhishTank returned HTTP 429 (rate limited).",
            )
        if response.status_code != 200:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.ERROR,
                detail=f"PhishTank returned HTTP {response.status_code}.",
            )

        return self._parse_response(response)

    def _parse_response(self, response: httpx.Response) -> ProviderResult:
        try:
            data = response.json()
        except ValueError:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.ERROR,
                detail="PhishTank returned non-JSON response data.",
            )

        if not isinstance(data, dict):
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.ERROR,
                detail="Unexpected PhishTank response format.",
            )

        results = data.get("results")
        if not isinstance(results, dict):
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.ERROR,
                detail="PhishTank response missing 'results' object.",
            )

        in_database = bool(results.get("in_database"))
        verified = bool(results.get("verified"))
        valid = bool(results.get("valid"))

        if in_database and verified and valid:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.MALICIOUS,
                detail="Verified active phishing URL in PhishTank database.",
            )

        return ProviderResult(
            provider=self.name,
            verdict=ReputationVerdict.NO_MATCH,
            detail="No verified phishing match returned by PhishTank.",
        )
