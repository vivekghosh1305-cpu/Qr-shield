"""URLhaus Community API reputation lookup adapter (Block 6).

Documentation: https://urlhaus.abuse.ch/api/
Requires `URLHAUS_AUTH_KEY` per current abuse.ch fair-use requirements.
Runs cleanly in `not_configured` mode when no key is configured.
"""

from __future__ import annotations

import os

import httpx

from app.services.reputation.base import (
    ProviderResult,
    ReputationVerdict,
    SimpleRateLimiter,
    TtlCache,
)

URLHAUS_LOOKUP_URL = "https://urlhaus-api.abuse.ch/v1/url/"


class UrlHausAdapter:
    """Independent URLhaus URL reputation connector."""

    name = "urlhaus"

    def __init__(
        self,
        *,
        auth_key: str | None = None,
        timeout_seconds: float = 4.0,
        cache: TtlCache | None = None,
        rate_limiter: SimpleRateLimiter | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._auth_key = (
            auth_key if auth_key is not None else os.getenv("URLHAUS_AUTH_KEY", "")
        ).strip()
        self._timeout_seconds = timeout_seconds
        self._cache = cache or TtlCache()
        self._rate_limiter = rate_limiter or SimpleRateLimiter(max_calls=30, period_seconds=60.0)
        self._http_client = http_client

    def lookup(self, normalized_url: str) -> ProviderResult:
        if not self._auth_key:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.NOT_CONFIGURED,
                detail="URLHAUS_AUTH_KEY is not configured.",
            )

        cached = self._cache.get(normalized_url)
        if cached is not None:
            return cached

        if not self._rate_limiter.allow():
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.RATE_LIMITED,
                detail="Local rate limit reached for URLhaus lookups.",
            )

        result = self._query_provider(normalized_url)
        if result.verdict in {ReputationVerdict.MALICIOUS, ReputationVerdict.NO_MATCH}:
            self._cache.set(normalized_url, result)
        return result

    def _query_provider(self, normalized_url: str) -> ProviderResult:
        headers = {"Auth-Key": self._auth_key}
        payload = {"url": normalized_url}
        try:
            if self._http_client is not None:
                response = self._http_client.post(
                    URLHAUS_LOOKUP_URL,
                    data=payload,
                    headers=headers,
                    timeout=self._timeout_seconds,
                )
            else:
                with httpx.Client(timeout=self._timeout_seconds) as client:
                    response = client.post(
                        URLHAUS_LOOKUP_URL,
                        data=payload,
                        headers=headers,
                    )
        except httpx.TimeoutException:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.UNAVAILABLE,
                detail="URLhaus lookup timed out.",
            )
        except httpx.HTTPError:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.UNAVAILABLE,
                detail="URLhaus service could not be reached.",
            )

        if response.status_code == 429:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.RATE_LIMITED,
                detail="URLhaus returned HTTP 429 (rate limited).",
            )
        if response.status_code != 200:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.ERROR,
                detail=f"URLhaus returned HTTP {response.status_code}.",
            )

        return self._parse_response(response)

    def _parse_response(self, response: httpx.Response) -> ProviderResult:
        try:
            data = response.json()
        except ValueError:
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.ERROR,
                detail="URLhaus returned non-JSON response data.",
            )

        if not isinstance(data, dict):
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.ERROR,
                detail="Unexpected URLhaus response format.",
            )

        query_status = str(data.get("query_status", "")).lower()
        if query_status == "ok":
            threat = data.get("threat") or "malware distribution"
            url_status = data.get("url_status") or "reported"
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.MALICIOUS,
                detail=f"Reported in URLhaus ({threat}, status: {url_status}).",
            )
        if query_status == "no_results":
            return ProviderResult(
                provider=self.name,
                verdict=ReputationVerdict.NO_MATCH,
                detail="No match returned by URLhaus.",
            )

        return ProviderResult(
            provider=self.name,
            verdict=ReputationVerdict.ERROR,
            detail=f"Unexpected URLhaus query status: {query_status or 'missing'}.",
        )
