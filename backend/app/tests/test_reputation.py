"""Mocked unit tests for Block 6 reputation adapters, caching, and rate limits."""

from __future__ import annotations

import json

import httpx

from app.services.reputation.base import (
    ProviderResult,
    ReputationVerdict,
    SimpleRateLimiter,
    TtlCache,
)
from app.services.reputation.coordinator import ReputationCoordinator
from app.services.reputation.phishtank import PhishTankAdapter
from app.services.reputation.urlhaus import UrlHausAdapter


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


class TestPhishTankAdapter:
    def test_not_configured_without_api_key(self) -> None:
        adapter = PhishTankAdapter(api_key="")
        result = adapter.lookup("https://example.com/")
        assert result.verdict == ReputationVerdict.NOT_CONFIGURED

    def test_verified_malicious_hit_and_cache(self) -> None:
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(
                200,
                json={"results": {"in_database": True, "verified": True, "valid": True}},
            )

        adapter = PhishTankAdapter(
            api_key="test-key",
            http_client=_mock_client(handler),
            cache=TtlCache(ttl_seconds=60),
        )
        first = adapter.lookup("https://phish.example.invalid/")
        second = adapter.lookup("https://phish.example.invalid/")

        assert first.verdict == ReputationVerdict.MALICIOUS
        assert first.from_cache is False
        assert second.verdict == ReputationVerdict.MALICIOUS
        assert second.from_cache is True
        assert calls == 1

    def test_timeout_and_rate_limit_handled_honestly(self) -> None:
        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timeout")

        adapter = PhishTankAdapter(api_key="test-key", http_client=_mock_client(timeout_handler))
        assert adapter.lookup("https://example.com/").verdict == ReputationVerdict.UNAVAILABLE

        limiter = SimpleRateLimiter(max_calls=1, period_seconds=60)
        ok_client = _mock_client(
            lambda req: httpx.Response(200, json={"results": {"in_database": False}})
        )
        limited = PhishTankAdapter(
            api_key="test-key",
            rate_limiter=limiter,
            http_client=ok_client,
        )
        assert limited.lookup("https://a.example/").verdict == ReputationVerdict.NO_MATCH
        assert limited.lookup("https://b.example/").verdict == ReputationVerdict.RATE_LIMITED

    def test_malformed_json_returns_error(self) -> None:
        client = _mock_client(lambda req: httpx.Response(200, content=b"{bad-json"))
        adapter = PhishTankAdapter(api_key="test-key", http_client=client)
        assert adapter.lookup("https://example.com/").verdict == ReputationVerdict.ERROR


class TestUrlHausAdapter:
    def test_not_configured_without_auth_key(self) -> None:
        adapter = UrlHausAdapter(auth_key="")
        assert adapter.lookup("https://example.com/").verdict == ReputationVerdict.NOT_CONFIGURED

    def test_malicious_hit_and_no_results(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request.content.decode()
            if "bad.example.invalid" in body:
                return httpx.Response(
                    200,
                    content=json.dumps(
                        {
                            "query_status": "ok",
                            "threat": "malware_download",
                            "url_status": "online",
                        }
                    ).encode(),
                    headers={"content-type": "application/json"},
                )
            return httpx.Response(200, json={"query_status": "no_results"})

        adapter = UrlHausAdapter(auth_key="test-auth", http_client=_mock_client(handler))
        hit = adapter.lookup("https://bad.example.invalid/dropper")
        miss = adapter.lookup("https://example.com/")

        assert hit.verdict == ReputationVerdict.MALICIOUS
        assert "malware_download" in (hit.detail or "")
        assert miss.verdict == ReputationVerdict.NO_MATCH

    def test_http_429_reports_rate_limited(self) -> None:
        client = _mock_client(lambda req: httpx.Response(429))
        adapter = UrlHausAdapter(auth_key="test-auth", http_client=client)
        assert adapter.lookup("https://example.com/").verdict == ReputationVerdict.RATE_LIMITED


class TestCoordinator:
    def test_reports_not_configured_when_no_keys(self) -> None:
        coord = ReputationCoordinator(
            providers=[PhishTankAdapter(api_key=""), UrlHausAdapter(auth_key="")]
        )
        summary = coord.check_url("https://example.com/")
        assert summary.status == "not_configured"
        assert summary.has_malicious_hit is False

    def test_malicious_hit_overrides_unavailable_provider(self) -> None:
        class MaliciousProvider:
            name = "mock_bad"

            def lookup(self, normalized_url: str) -> ProviderResult:
                return ProviderResult(
                    provider=self.name,
                    verdict=ReputationVerdict.MALICIOUS,
                    detail="known bad",
                )

        class DownProvider:
            name = "mock_down"

            def lookup(self, normalized_url: str) -> ProviderResult:
                raise RuntimeError("boom")

        summary = ReputationCoordinator(providers=[MaliciousProvider(), DownProvider()]).check_url(
            "https://bad.example.invalid/"
        )
        assert summary.status == "malicious"
        assert summary.has_malicious_hit is True
