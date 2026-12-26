"""Security, SSRF redirect, and ML-override tests (Blocks 7 & 12)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.schemas.analysis import RiskLevel
from app.security.url_safety import UrlValidationError, validate_redirect_target
from app.services.ml_classifier import MlUrlClassifier
from app.services.reputation.base import ProviderResult, ReputationVerdict
from app.services.reputation.coordinator import ReputationCoordinator
from app.services.risk_engine import RiskEngine
from app.services.url_features import extract_url_features

client = TestClient(app)


class TestMlClassifierSafety:
    def test_missing_artifact_reports_unavailable_honestly(self, tmp_path: Path) -> None:
        classifier = MlUrlClassifier(model_path=tmp_path / "does_not_exist.joblib")
        features = extract_url_features("https://example.com/guide")
        result = classifier.predict(features)
        assert result["status"] == "unavailable"
        assert result["malicious_probability"] is None

    def test_trained_artifact_scores_urls(self) -> None:
        classifier = MlUrlClassifier()
        features = extract_url_features("https://example.com/guide")
        result = classifier.predict(features)
        assert result["status"] == "scored"
        assert 0.0 <= result["malicious_probability"] <= 1.0

    def test_benign_ml_score_cannot_downgrade_malicious_reputation(self) -> None:
        class BenignMlStub(MlUrlClassifier):
            def predict(self, features):
                return {
                    "status": "scored",
                    "model_version": "stub",
                    "feature_version": "v1",
                    "malicious_probability": 0.01,
                    "advisory_label": "low_risk_estimate",
                    "note": "Stub benign score",
                }

        class MaliciousReputationStub:
            name = "mock_phishtank"

            def lookup(self, normalized_url: str) -> ProviderResult:
                return ProviderResult(
                    provider=self.name,
                    verdict=ReputationVerdict.MALICIOUS,
                    detail="verified phishing fixture",
                )

        engine = RiskEngine(
            reputation_coordinator=ReputationCoordinator(
                providers=[MaliciousReputationStub()]
            ),
            ml_classifier=BenignMlStub(),
        )
        result = engine.analyze("https://example.com/")
        assert result.risk_level == RiskLevel.DANGEROUS
        assert result.risk_score == 0.01
        assert any("mock_phishtank" in r for r in result.reasons)


class TestRedirectAndSsrfDefenses:
    @pytest.mark.parametrize(
        "target",
        [
            "http://127.0.0.1/admin",
            "http://localhost:8000/internal",
            "http://10.0.0.1/router",
            "http://172.16.5.4/private",
            "http://192.168.1.1/setup",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/secret",
            "http://[::ffff:127.0.0.1]/bypass",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://2130706433/decimal",
            "http://0x7f000001/hex",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<p>x</p>",
        ],
    )
    def test_blocks_ssrf_and_unsafe_redirect_targets(self, target: str) -> None:
        with pytest.raises(UrlValidationError):
            validate_redirect_target(target, hop_count=1)

    def test_blocks_private_resolved_dns_ip(self) -> None:
        with pytest.raises(UrlValidationError):
            validate_redirect_target(
                "https://example.com/step2",
                hop_count=1,
                resolved_ips=["192.168.0.10"],
            )

    def test_blocks_excessive_redirect_hops(self) -> None:
        with pytest.raises(UrlValidationError):
            validate_redirect_target(
                "https://example.com/loop",
                hop_count=6,
                max_hops=5,
            )

    def test_allows_public_https_redirect_within_hop_limit(self) -> None:
        validated = validate_redirect_target(
            "https://example.com/final",
            hop_count=2,
            resolved_ips=["93.184.216.34"],
        )
        assert validated.normalized_url == "https://example.com/final"


class TestMalformedPayloadResilience:
    @pytest.mark.parametrize(
        "payload",
        [
            "   ",
            "https://",
            "https://example.com:notaport",
            "https://example.com/\x00nullbyte",
            "upi://collect?pa=bad",
            "BEGIN:VCARD\nFN:Incomplete",
            "WIFI:T:WPA;S:NoTerminator",
            "intent://scan/#Intent;scheme=zxing;end",
            "javascript:alert(1)",
        ],
    )
    def test_analyze_api_handles_malformed_and_unsafe_inputs_safely(
        self, payload: str
    ) -> None:
        response = client.post("/api/v1/analyze", json={"payload": payload})
        assert response.status_code == 200
        body = response.json()
        assert body["raw_payload"] == payload
        assert body["risk_level"] in {"dangerous", "suspicious"}
