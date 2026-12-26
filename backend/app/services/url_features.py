"""Static, offline URL feature extractor (Block 5).

Never fetches remote URLs. All features are derived purely from validated
URL syntax and documented lexical heuristics.
"""

from __future__ import annotations

import re

from app.schemas.analysis import UrlFeatures
from app.security.url_safety import validate_and_normalize_url

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}

# Lexical tokens frequently observed in phishing / fake-payment lures.
# Presence of a token is advisory only — never proof of malice by itself.
_SUSPICIOUS_TOKENS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "password",
    "bank",
    "banking",
    "upi",
    "kyc",
    "refund",
    "cashback",
    "reward",
    "claim",
    "wallet",
    "urgent",
    "suspended",
    "unlock",
    "confirm",
    "otp",
)

# Common URL-shortening domains that obscure the final destination.
_KNOWN_SHORTENERS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
    }
)

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_SUSPICIOUS_ENCODING_RE = re.compile(r"%(?:25|00|0d|0a|2e%2e|3c|3e)", re.IGNORECASE)


def extract_url_features(raw_url: str, *, max_length: int = 4096) -> UrlFeatures:
    """Validate `raw_url` and extract explainable static features without network calls."""
    validated = validate_and_normalize_url(raw_url, max_length=max_length)
    ascii_host = validated.ascii_hostname
    warnings = list(validated.warnings)

    tld = ""
    subdomain_count = 0
    if not validated.is_ip_literal and "." in ascii_host:
        labels = ascii_host.split(".")
        tld = labels[-1]
        # Simple heuristic: labels beyond registrable pair (e.g., sub.example.com -> 1).
        subdomain_count = max(0, len(labels) - 2)

    is_known_shortener = ascii_host in _KNOWN_SHORTENERS
    if is_known_shortener:
        warnings.append("URL uses a link shortener, which hides the true destination.")

    token_source = f"{ascii_host} {validated.path} {validated.query}".lower()
    words = set(filter(None, _TOKEN_SPLIT_RE.split(token_source)))
    suspicious_tokens = sorted(tok for tok in _SUSPICIOUS_TOKENS if tok in words)
    if suspicious_tokens:
        warnings.append(
            f"URL contains sensitive/lure keyword(s): {', '.join(suspicious_tokens)}."
        )

    has_suspicious_encoding = bool(
        _SUSPICIOUS_ENCODING_RE.search(validated.path)
        or _SUSPICIOUS_ENCODING_RE.search(validated.query)
    )
    if has_suspicious_encoding:
        warnings.append("URL contains unusual or double-encoded percent sequences.")

    has_non_standard_port = (
        validated.port is not None
        and validated.port != _DEFAULT_PORTS[validated.scheme]
    )

    return UrlFeatures(
        raw_url=validated.raw_url,
        normalized_url=validated.normalized_url,
        scheme=validated.scheme,
        hostname=ascii_host,
        tld=tld,
        is_https=validated.scheme == "https",
        url_length=len(validated.normalized_url),
        hostname_length=len(ascii_host),
        path_length=len(validated.path),
        query_length=len(validated.query),
        subdomain_count=subdomain_count,
        dot_count=ascii_host.count("."),
        hyphen_count=ascii_host.count("-"),
        digit_count=sum(ch.isdigit() for ch in ascii_host),
        has_ip_literal=validated.is_ip_literal,
        is_non_public_ip=validated.is_non_public_ip,
        is_obfuscated_ip=validated.is_obfuscated_ip,
        has_punycode=validated.has_punycode,
        has_userinfo=validated.has_userinfo,
        has_non_standard_port=has_non_standard_port,
        has_suspicious_encoding=has_suspicious_encoding,
        is_known_shortener=is_known_shortener,
        suspicious_tokens=suspicious_tokens,
        warnings=warnings,
    )
