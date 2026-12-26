"""Unit tests for Block 5 URL validation, normalization, SSRF IP checks, and features."""

from __future__ import annotations

import pytest

from app.security.url_safety import (
    UrlValidationError,
    is_non_public_ip_str,
    validate_and_normalize_url,
)
from app.services.url_features import extract_url_features


class TestUrlValidationAndNormalization:
    def test_normalizes_without_modifying_raw_url(self) -> None:
        raw = "  HTTPS://Example.COM:443  "
        validated = validate_and_normalize_url(raw)
        assert validated.raw_url == raw
        assert validated.normalized_url == "https://example.com/"
        assert validated.scheme == "https"
        assert validated.ascii_hostname == "example.com"
        assert validated.has_punycode is False
        assert validated.is_non_public_ip is False

    def test_strips_default_http_port_and_warns_http(self) -> None:
        validated = validate_and_normalize_url("http://example.com:80/test")
        assert validated.normalized_url == "http://example.com/test"
        assert any("unencrypted HTTP" in w for w in validated.warnings)

    def test_keeps_non_standard_port_and_warns(self) -> None:
        validated = validate_and_normalize_url("https://example.com:8443/api")
        assert validated.normalized_url == "https://example.com:8443/api"
        assert any("non-standard port" in w for w in validated.warnings)

    def test_detects_punycode_and_idn_domains(self) -> None:
        puny = validate_and_normalize_url("https://xn--exmple-cua.com/")
        assert puny.has_punycode is True
        assert any("punycode" in w for w in puny.warnings)

        idn = validate_and_normalize_url("https://bücher.example/")
        assert idn.has_punycode is True
        assert idn.ascii_hostname.startswith("xn--")

    def test_detects_ipv4_ipv6_and_obfuscated_ip(self) -> None:
        ipv4 = validate_and_normalize_url("http://93.184.216.34/page")
        assert ipv4.is_ip_literal is True
        assert ipv4.is_non_public_ip is False

        ipv6 = validate_and_normalize_url("https://[2001:db8::1]/test")
        assert ipv6.is_ip_literal is True
        assert ipv6.is_non_public_ip is True

        obf_dec = validate_and_normalize_url("http://2130706433/")
        assert obf_dec.is_obfuscated_ip is True
        assert obf_dec.is_non_public_ip is True

        obf_hex = validate_and_normalize_url("http://0x7f000001/")
        assert obf_hex.is_obfuscated_ip is True
        assert obf_hex.is_non_public_ip is True

        obf_oct = validate_and_normalize_url("http://0177.0.0.1/")
        assert obf_oct.is_obfuscated_ip is True
        assert obf_oct.is_non_public_ip is True

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "javascript:alert(1)",
            "upi://pay?pa=demo@example",
            "ftp://example.com/file",
            "https://",
            "https://example.com/has space",
            "https://example.com:99999/",
            "https://example.com/\x00bad",
            "https://bad_label.example.com/",
        ],
    )
    def test_rejects_invalid_or_disallowed_urls(self, bad_url: str) -> None:
        with pytest.raises(UrlValidationError):
            validate_and_normalize_url(bad_url)

    def test_rejects_oversized_url(self) -> None:
        with pytest.raises(UrlValidationError):
            validate_and_normalize_url("https://example.com/" + "a" * 5000, max_length=4096)


class TestSsrfIpClassification:
    @pytest.mark.parametrize(
        "ip_str",
        [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fe80::1%en0",
            "fc00::1",
            "::ffff:127.0.0.1",
            "fd00:ec2::254",
            "2130706433",
            "0x7f000001",
        ],
    )
    def test_blocks_non_public_and_metadata_ips(self, ip_str: str) -> None:
        assert is_non_public_ip_str(ip_str) is True

    @pytest.mark.parametrize("public_ip", ["93.184.216.34", "8.8.8.8", "1.1.1.1"])
    def test_allows_public_global_ips(self, public_ip: str) -> None:
        assert is_non_public_ip_str(public_ip) is False


class TestUrlFeatureExtraction:
    def test_benign_url_features(self) -> None:
        features = extract_url_features("https://example.com/docs/guide")
        assert features.is_https is True
        assert features.hostname == "example.com"
        assert features.tld == "com"
        assert features.subdomain_count == 0
        assert features.has_ip_literal is False
        assert features.has_punycode is False
        assert features.has_userinfo is False
        assert features.is_known_shortener is False
        assert features.suspicious_tokens == []
        assert features.warnings == []

    def test_suspicious_phishing_like_url_features(self) -> None:
        raw = "http://fake-bank.login.verify.example.invalid:8080/upi/kyc?redirect=%252fhome"
        features = extract_url_features(raw)
        assert features.is_https is False
        assert features.subdomain_count == 3
        assert features.hyphen_count == 1
        assert features.has_non_standard_port is True
        assert features.has_suspicious_encoding is True
        assert {"bank", "kyc", "login", "upi", "verify"}.issubset(
            set(features.suspicious_tokens)
        )
        assert features.raw_url == raw

    def test_detects_shortener_and_userinfo(self) -> None:
        short = extract_url_features("https://bit.ly/3example")
        assert short.is_known_shortener is True

        userinfo = extract_url_features("https://trusted.example.com@other.example.invalid/login")
        assert userinfo.has_userinfo is True
        assert userinfo.hostname == "other.example.invalid"

    def test_localhost_flagged_as_non_public(self) -> None:
        features = extract_url_features("http://localhost:8000/admin")
        assert features.is_non_public_ip is True
        assert any("localhost" in w for w in features.warnings)
