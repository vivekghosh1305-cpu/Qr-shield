"""Unit tests for Block 8 risk engine and Block 10 `/api/v1/analyze` endpoint."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app
from app.schemas.analysis import PayloadType, RiskLevel
from app.services.reputation.base import ProviderResult, ReputationVerdict
from app.services.reputation.coordinator import ReputationCoordinator
from app.services.reputation.phishtank import PhishTankAdapter
from app.services.reputation.urlhaus import UrlHausAdapter
from app.services.risk_engine import RiskEngine

client = TestClient(app)


def _offline_engine() -> RiskEngine:
    return RiskEngine(
        reputation_coordinator=ReputationCoordinator(
            providers=[PhishTankAdapter(api_key=""), UrlHausAdapter(auth_key="")]
        )
    )


class TestRiskEngine:
    def test_confirmed_malicious_reputation_is_always_dangerous(self) -> None:
        class MaliciousStub:
            name = "stub_feed"

            def lookup(self, normalized_url: str) -> ProviderResult:
                return ProviderResult(
                    provider=self.name,
                    verdict=ReputationVerdict.MALICIOUS,
                    detail="verified phishing fixture",
                )

        engine = RiskEngine(
            reputation_coordinator=ReputationCoordinator(providers=[MaliciousStub()])
        )
        result = engine.analyze("https://example.com/")
        assert result.risk_level == RiskLevel.DANGEROUS
        assert any("stub_feed" in r for r in result.reasons)

    def test_benign_url_reports_no_known_threat_not_safe_guarantee(self) -> None:
        result = _offline_engine().analyze("https://example.com/guide")
        assert result.payload_type == PayloadType.WEB_URL
        assert result.risk_level == RiskLevel.NO_KNOWN_THREAT
        assert result.risk_label == "No known threat detected"
        assert "NOT a guarantee" in result.disclaimer

    def test_phishing_like_url_is_suspicious_with_reasons(self) -> None:
        result = _offline_engine().analyze("http://fake-bank.login.example.invalid/upi/kyc")
        assert result.risk_level == RiskLevel.SUSPICIOUS
        assert any("unencrypted HTTP" in r for r in result.reasons)
        assert any("bank" in r or "login" in r for r in result.reasons)

    def test_obfuscated_ip_and_dangerous_schemes_are_dangerous(self) -> None:
        assert _offline_engine().analyze("http://0x7f000001/").risk_level == RiskLevel.DANGEROUS
        assert _offline_engine().analyze("javascript:alert(1)").risk_level == RiskLevel.DANGEROUS

    def test_upi_payment_returns_parsed_details_without_identity_claim(self) -> None:
        raw = "upi://pay?pa=demoshop@example&pn=Demo%20Shop&am=100.00&cu=INR"
        result = _offline_engine().analyze(raw)
        assert result.payload_type == PayloadType.PAYMENT_URI
        assert result.risk_level == RiskLevel.UNKNOWN
        assert result.risk_label == "Verify Recipient"
        assert result.payment_details is not None
        assert result.payment_details.payee_address == "demoshop@example"
        assert result.payment_details.payee_name_display == "Demo Shop"
        assert result.payment_details.identity_verified is False

    def test_open_wifi_is_suspicious(self) -> None:
        result = _offline_engine().analyze("WIFI:T:nopass;S:FreeAirport;;")
        assert result.payload_type == PayloadType.WIFI_CONFIG
        assert result.risk_level == RiskLevel.SUSPICIOUS


class TestAnalyzeApi:
    def test_post_analyze_valid_url(self) -> None:
        response = client.post(
            "/api/v1/analyze",
            json={"payload": "https://example.com/docs", "source": "camera"},
        )
        assert response.status_code == 200
        body = response.json()
        assert body["api_version"] == "v1"
        assert body["payload_type"] == "web_url"
        assert body["risk_level"] == "no_known_threat"
        assert body["raw_payload"] == "https://example.com/docs"

    def test_post_analyze_upi_payment(self) -> None:
        response = client.post(
            "/api/v1/analyze",
            json={
                "payload": "upi://pay?pa=demo@example&pn=Demo%20Cafe&am=50&cu=INR",
                "source": "gallery",
            },
        )
        assert response.status_code == 200
        body = response.json()
        assert body["payload_type"] == "payment_uri"
        assert body["payment_details"]["payee_name_display"] == "Demo Cafe"
        assert body["payment_details"]["identity_verified"] is False

    def test_post_analyze_rejects_empty_and_oversized_payload(self) -> None:
        assert client.post("/api/v1/analyze", json={"payload": ""}).status_code == 422
        assert client.post("/api/v1/analyze", json={"payload": "a" * 5000}).status_code == 422
