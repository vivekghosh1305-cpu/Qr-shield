"""Unit tests for Block 4 deterministic QR payload classification."""

from __future__ import annotations

import pytest

from app.schemas.analysis import PayloadType
from app.services.payload_parser import classify_payload


class TestWebUrlClassification:
    def test_https_url_is_classified_and_preserved(self) -> None:
        raw = "  https://example.com/path?a=1  "
        result = classify_payload(raw)
        assert result.payload_type == PayloadType.WEB_URL
        assert result.scheme == "https"
        assert result.is_supported is True
        assert result.raw_payload == raw
        assert result.metadata["hostname"] == "example.com"
        assert result.warnings == []

    def test_http_url_warns_about_unencrypted_transport(self) -> None:
        result = classify_payload("HTTP://example.com/login")
        assert result.payload_type == PayloadType.WEB_URL
        assert result.scheme == "http"
        assert any("unencrypted HTTP" in w for w in result.warnings)

    def test_url_with_embedded_userinfo_adds_warning(self) -> None:
        result = classify_payload("https://bank.example.com@phish.invalid/login")
        assert result.payload_type == PayloadType.WEB_URL
        assert any("userinfo" in w for w in result.warnings)

    @pytest.mark.parametrize(
        "bad_url",
        [
            "https://",
            "http://",
            "https:",
            "https://example.com:invalidport/path",
            "https://example.com/has space",
            "https:///missing-host",
        ],
    )
    def test_malformed_web_urls(self, bad_url: str) -> None:
        result = classify_payload(bad_url)
        assert result.payload_type == PayloadType.MALFORMED
        assert result.is_supported is False


class TestPaymentUriClassification:
    def test_valid_upi_pay_uri_warns_identity_unverified(self) -> None:
        raw = "upi://pay?pa=demo@example&pn=Demo+Shop&am=100.00&cu=INR"
        result = classify_payload(raw)
        assert result.payload_type == PayloadType.PAYMENT_URI
        assert result.scheme == "upi"
        assert result.is_supported is True
        assert result.raw_payload == raw
        assert result.metadata["action"] == "pay"
        assert any("does not verify" in w for w in result.warnings)

    @pytest.mark.parametrize(
        "bad_upi",
        [
            "upi:",
            "upi://",
            "upi://collect?pa=demo@example",
        ],
    )
    def test_malformed_upi_uris(self, bad_upi: str) -> None:
        result = classify_payload(bad_upi)
        assert result.payload_type == PayloadType.MALFORMED
        assert result.is_supported is False


class TestContactAndWifiClassification:
    def test_valid_vcard(self) -> None:
        raw = "BEGIN:VCARD\nVERSION:3.0\nFN:Example User\nEND:VCARD"
        result = classify_payload(raw)
        assert result.payload_type == PayloadType.CONTACT_CARD
        assert result.is_supported is True
        assert result.metadata["format"] == "vcard"
        assert result.metadata["has_name_field"] is True

    def test_truncated_vcard_is_malformed(self) -> None:
        result = classify_payload("BEGIN:VCARD\nFN:Broken")
        assert result.payload_type == PayloadType.MALFORMED
        assert result.is_supported is False

    def test_valid_mecard(self) -> None:
        result = classify_payload("MECARD:N:Example,User;TEL:5550100;;")
        assert result.payload_type == PayloadType.CONTACT_CARD
        assert result.metadata["format"] == "mecard"

    def test_truncated_mecard_is_malformed(self) -> None:
        result = classify_payload("MECARD:N:Example,User")
        assert result.payload_type == PayloadType.MALFORMED

    def test_valid_wifi_does_not_leak_password_into_metadata(self) -> None:
        result = classify_payload("WIFI:T:WPA;S:CafeGuest;P:supersecret;;")
        assert result.payload_type == PayloadType.WIFI_CONFIG
        assert result.is_supported is True
        assert result.metadata["ssid"] == "CafeGuest"
        assert result.metadata["auth_type"] == "WPA"
        assert result.metadata["has_password"] is True
        assert "supersecret" not in str(result.metadata)

    def test_open_wifi_and_wep_wifi_warn(self) -> None:
        open_wifi = classify_payload("WIFI:T:nopass;S:FreeAirport;;")
        assert any("no encryption" in w for w in open_wifi.warnings)

        wep_wifi = classify_payload("WIFI:T:WEP;S:LegacyNet;P:12345;;")
        assert any("WEP" in w for w in wep_wifi.warnings)

    def test_malformed_wifi_missing_ssid_or_terminator(self) -> None:
        assert classify_payload("WIFI:T:WPA;P:pass;;").payload_type == PayloadType.MALFORMED
        assert classify_payload("WIFI:T:WPA;S:Cafe").payload_type == PayloadType.MALFORMED


class TestPlainTextAndUnsupportedSchemes:
    @pytest.mark.parametrize(
        "text",
        [
            "Hello world",
            "Note: check receipt at desk",
            "Meet at 10:30 tomorrow",
            "token:abc123",
        ],
    )
    def test_plain_text_fallback(self, text: str) -> None:
        result = classify_payload(text)
        assert result.payload_type == PayloadType.PLAIN_TEXT
        assert result.is_supported is True
        assert result.raw_payload == text

    @pytest.mark.parametrize(
        "dangerous",
        [
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "file:///etc/passwd",
            "intent://scan/#Intent;scheme=zxing;end",
            "vbscript:msgbox(1)",
        ],
    )
    def test_high_risk_schemes_blocked_as_unsupported(self, dangerous: str) -> None:
        result = classify_payload(dangerous)
        assert result.payload_type == PayloadType.UNSUPPORTED_SCHEME
        assert result.is_supported is False
        assert any("dangerous" in w.lower() or "unsafe" in w.lower() for w in result.warnings)

    @pytest.mark.parametrize(
        "other_scheme",
        [
            "mailto:user@example.com",
            "tel:+15550100",
            "ftp://files.example.com/archive.zip",
            "customapp://open/item",
        ],
    )
    def test_other_non_web_schemes_are_unsupported(self, other_scheme: str) -> None:
        result = classify_payload(other_scheme)
        assert result.payload_type == PayloadType.UNSUPPORTED_SCHEME
        assert result.is_supported is False

    @pytest.mark.parametrize("empty_value", ["", "   ", "\n\t"])
    def test_empty_or_whitespace_is_malformed(self, empty_value: str) -> None:
        result = classify_payload(empty_value)
        assert result.payload_type == PayloadType.MALFORMED
        assert result.is_supported is False

    def test_oversized_payload_is_malformed(self) -> None:
        result = classify_payload("a" * 5000, max_length=4096)
        assert result.payload_type == PayloadType.MALFORMED
        assert result.is_supported is False

    def test_uri_with_control_chars_is_malformed(self) -> None:
        result = classify_payload("https://example.com/\x00evil")
        assert result.payload_type == PayloadType.MALFORMED
        assert result.is_supported is False
