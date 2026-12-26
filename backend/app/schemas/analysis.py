"""Explicit API and domain schemas for QR payload classification and analysis.

Block 4 introduces payload classification models; later blocks (5–9) will
extend this module with URL feature, reputation, ML, risk, and payment schemas.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class PayloadType(StrEnum):
    """Supported QR payload categories."""

    WEB_URL = "web_url"
    PAYMENT_URI = "payment_uri"
    CONTACT_CARD = "contact_card"
    WIFI_CONFIG = "wifi_config"
    PLAIN_TEXT = "plain_text"
    UNSUPPORTED_SCHEME = "unsupported_scheme"
    MALFORMED = "malformed"


class ParsedPayload(BaseModel):
    """Structured result of classifying a raw QR payload.

    `raw_payload` is always preserved verbatim for safe display in the client.
    No network access or external action is performed during parsing.
    """

    raw_payload: str = Field(..., description="Exact decoded QR text.")
    payload_type: PayloadType = Field(..., description="Detected payload category.")
    scheme: str | None = Field(
        default=None,
        description="Lowercased URI scheme when present (e.g., 'https', 'upi').",
    )
    normalized_type_label: str = Field(
        ...,
        description="Plain-language label suitable for UI display.",
    )
    is_supported: bool = Field(
        ...,
        description="Whether QRShield supports structured inspection for this type.",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Cautionary or diagnostic notes from structural classification.",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Non-authoritative structural hints extracted without network calls.",
    )


class ValidatedUrl(BaseModel):
    """Normalized URL details produced without changing `raw_url` or fetching it."""

    raw_url: str
    normalized_url: str
    scheme: str
    hostname: str
    ascii_hostname: str
    port: int | None = None
    path: str
    query: str
    has_userinfo: bool = False
    is_ip_literal: bool = False
    is_non_public_ip: bool = False
    is_obfuscated_ip: bool = False
    has_punycode: bool = False
    warnings: list[str] = Field(default_factory=list)


class UrlFeatures(BaseModel):
    """Explainable static URL features extracted offline (Block 5).

    These features support both deterministic risk rules (Block 8) and the
    optional ML classifier (Block 7). No network retrieval is performed.
    """

    raw_url: str
    normalized_url: str
    scheme: str
    hostname: str
    tld: str
    is_https: bool
    url_length: int
    hostname_length: int
    path_length: int
    query_length: int
    subdomain_count: int
    dot_count: int
    hyphen_count: int
    digit_count: int
    has_ip_literal: bool
    is_non_public_ip: bool
    is_obfuscated_ip: bool
    has_punycode: bool
    has_userinfo: bool
    has_non_standard_port: bool
    has_suspicious_encoding: bool
    is_known_shortener: bool
    suspicious_tokens: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class RiskLevel(StrEnum):
    """User-facing risk presentation levels per `prd.md`."""

    DANGEROUS = "dangerous"
    SUSPICIOUS = "suspicious"
    NO_KNOWN_THREAT = "no_known_threat"
    UNKNOWN = "unknown"


class PaymentDetails(BaseModel):
    """Structured preview of a supported payment URI (Block 9).

    Both raw encoded values and decoded display values are preserved where helpful.
    Parsing NEVER verifies the real-world identity of the recipient.
    """

    scheme: str = "upi"
    action: str = "pay"
    payee_address: str | None = Field(
        default=None,
        description="Payee VPA (`pa`) exactly as encoded/provided.",
    )
    payee_name_encoded: str | None = Field(
        default=None,
        description="Raw encoded `pn` parameter from the QR URI.",
    )
    payee_name_display: str | None = Field(
        default=None,
        description="URL-decoded `pn` value for readability (unverified).",
    )
    amount: str | None = Field(
        default=None,
        description="Exact `am` amount string if specified.",
    )
    currency: str | None = Field(
        default=None,
        description="Exact `cu` currency code if specified.",
    )
    transaction_note: str | None = Field(
        default=None,
        description="Decoded `tn` note if specified.",
    )
    transaction_ref: str | None = Field(
        default=None,
        description="Exact `tr` reference if specified.",
    )
    merchant_code: str | None = Field(
        default=None,
        description="Exact `mc` merchant category code if specified.",
    )
    mode: str | None = Field(default=None)
    purpose: str | None = Field(default=None)
    is_valid: bool = True
    identity_verified: bool = False
    warnings: list[str] = Field(default_factory=list)
    identity_notice: str = (
        "Parsing a payment URI does NOT verify the recipient's real-world identity. "
        "Confirm the recipient name and amount inside your payment app before paying."
    )


class AnalyzeRequest(BaseModel):
    """Request body for `POST /api/v1/analyze`."""

    payload: str = Field(..., min_length=1, max_length=4096)
    source: str = Field(
        default="qr_scan",
        max_length=32,
        description="Origin of the payload (e.g., 'camera', 'gallery', 'qr_scan').",
    )


class AnalysisResponse(BaseModel):
    """Versioned response schema for `POST /api/v1/analyze`."""

    api_version: str = "v1"
    raw_payload: str
    payload_type: PayloadType
    type_label: str
    risk_level: RiskLevel
    risk_label: str
    risk_score: float | None = Field(
        default=None,
        description=(
            "Optional advisory malicious probability estimate (0.0–1.0) from ML model. "
            "Never overrides reputation hits."
        ),
    )
    reasons: list[str] = Field(default_factory=list)
    reputation: dict[str, Any] = Field(
        default_factory=lambda: {"status": "not_checked"}
    )
    ml_assessment: dict[str, Any] = Field(
        default_factory=lambda: {"status": "not_checked"}
    )
    url_features: UrlFeatures | None = None
    payment_details: PaymentDetails | None = None
    parsed_metadata: dict[str, Any] = Field(default_factory=dict)
    recommended_action: str
    disclaimer: str
