"""Explainable risk engine combining payload classification, URL rules, and reputation (Block 8).

Decision priority (per `architecture.md` and `agent.md`):
1. Confirmed malicious reputation hit -> `dangerous` (cannot be downgraded by ML or rules).
2. High-risk unsupported schemes (`javascript:`, `data:`, `file:`, `intent:`, etc.)
   or obfuscated IP hosts -> `dangerous`.
3. Concerning static URL signals, malformed payloads, invalid payment parameters,
   or open/WEP Wi-Fi -> `suspicious`.
4. Valid `web_url` with no known threat hits -> `no_known_threat` (never labeled "safe").
5. Other benign-structured payloads (`payment_uri`, `contact_card`, `wifi_config`,
   `plain_text`) -> `unknown` or cautionary wording without identity/safety guarantees.
"""

from __future__ import annotations

from app.schemas.analysis import (
    AnalysisResponse,
    ParsedPayload,
    PaymentDetails,
    PayloadType,
    RiskLevel,
    UrlFeatures,
)
from app.security.url_safety import UrlValidationError
from app.services.ml_classifier import MlUrlClassifier
from app.services.payload_parser import classify_payload
from app.services.payment_parser import parse_upi_payment_uri
from app.services.reputation.base import ReputationSummary, ReputationVerdict
from app.services.reputation.coordinator import ReputationCoordinator
from app.services.url_features import extract_url_features

_RISK_LABELS: dict[RiskLevel, str] = {
    RiskLevel.DANGEROUS: "Dangerous",
    RiskLevel.SUSPICIOUS: "Suspicious",
    RiskLevel.NO_KNOWN_THREAT: "No known threat detected",
    RiskLevel.UNKNOWN: "Review required",
}

_HIGH_RISK_SCHEMES = frozenset(
    {"javascript", "vbscript", "data", "file", "intent", "blob", "about"}
)


class RiskEngine:
    """Evaluates a raw QR payload and returns a plain-language `AnalysisResponse`."""

    def __init__(
        self,
        *,
        reputation_coordinator: ReputationCoordinator | None = None,
        ml_classifier: MlUrlClassifier | None = None,
        max_payload_length: int = 4096,
    ) -> None:
        self._reputation = reputation_coordinator or ReputationCoordinator()
        self._ml_classifier = ml_classifier or MlUrlClassifier()
        self._max_payload_length = max_payload_length

    def analyze(self, raw_payload: str) -> AnalysisResponse:
        parsed = classify_payload(raw_payload, max_length=self._max_payload_length)

        if parsed.payload_type == PayloadType.WEB_URL:
            return self._analyze_web_url(parsed)

        if parsed.payload_type == PayloadType.PAYMENT_URI:
            return self._analyze_payment_uri(parsed)

        if parsed.payload_type == PayloadType.UNSUPPORTED_SCHEME:
            return self._analyze_unsupported_scheme(parsed)

        if parsed.payload_type == PayloadType.MALFORMED:
            return AnalysisResponse(
                raw_payload=parsed.raw_payload,
                payload_type=parsed.payload_type,
                type_label=parsed.normalized_type_label,
                risk_level=RiskLevel.SUSPICIOUS,
                risk_label=_RISK_LABELS[RiskLevel.SUSPICIOUS],
                reasons=parsed.warnings or ["Payload structure is malformed."],
                parsed_metadata=parsed.metadata,
                recommended_action="Do not open or act on this malformed QR code.",
                disclaimer="Malformed payloads cannot be reliably verified.",
            )

        if parsed.payload_type == PayloadType.WIFI_CONFIG:
            auth = str(parsed.metadata.get("auth_type", "")).upper()
            risk = (
                RiskLevel.SUSPICIOUS
                if auth in {"NOPASS", "NONE", "", "WEP"}
                else RiskLevel.UNKNOWN
            )
            return AnalysisResponse(
                raw_payload=parsed.raw_payload,
                payload_type=parsed.payload_type,
                type_label=parsed.normalized_type_label,
                risk_level=risk,
                risk_label=_RISK_LABELS[risk],
                reasons=parsed.warnings or ["Wi-Fi configuration decoded."],
                parsed_metadata=parsed.metadata,
                recommended_action=(
                    "Confirm this network name with the venue before connecting manually."
                ),
                disclaimer="QRShield never joins Wi-Fi networks automatically.",
            )

        if parsed.payload_type == PayloadType.CONTACT_CARD:
            return AnalysisResponse(
                raw_payload=parsed.raw_payload,
                payload_type=parsed.payload_type,
                type_label=parsed.normalized_type_label,
                risk_level=RiskLevel.UNKNOWN,
                risk_label=_RISK_LABELS[RiskLevel.UNKNOWN],
                reasons=parsed.warnings,
                parsed_metadata=parsed.metadata,
                recommended_action="Review the contact details carefully before saving.",
                disclaimer="QRShield does not verify contact identities or add contacts automatically.",
            )

        # Plain text fallback.
        reasons = list(parsed.warnings)
        if not reasons:
            reasons.append("Decoded as plain text. No executable link or payment URI was detected.")
        return AnalysisResponse(
            raw_payload=parsed.raw_payload,
            payload_type=parsed.payload_type,
            type_label=parsed.normalized_type_label,
            risk_level=RiskLevel.NO_KNOWN_THREAT if not parsed.warnings else RiskLevel.SUSPICIOUS,
            risk_label=_RISK_LABELS[
                RiskLevel.NO_KNOWN_THREAT if not parsed.warnings else RiskLevel.SUSPICIOUS
            ],
            reasons=reasons,
            parsed_metadata=parsed.metadata,
            recommended_action="Read the text carefully. Do not follow untrusted instructions.",
            disclaimer="No automated claim of safety is made for plain-text instructions.",
        )

    def _analyze_web_url(self, parsed: ParsedPayload) -> AnalysisResponse:
        try:
            features = extract_url_features(
                parsed.raw_payload,
                max_length=self._max_payload_length,
            )
        except UrlValidationError as exc:
            return AnalysisResponse(
                raw_payload=parsed.raw_payload,
                payload_type=PayloadType.MALFORMED,
                type_label="Malformed Payload",
                risk_level=RiskLevel.SUSPICIOUS,
                risk_label=_RISK_LABELS[RiskLevel.SUSPICIOUS],
                reasons=[str(exc)],
                recommended_action="Do not open this invalid URL.",
                disclaimer="URL validation failed before any reputation check.",
            )

        reputation = self._reputation.check_url(features.normalized_url)
        ml_assessment = self._ml_classifier.predict(features)
        risk_score = ml_assessment.get("malicious_probability")
        risk_level, reasons = self._score_url(features, reputation, ml_assessment)

        if risk_level == RiskLevel.DANGEROUS:
            action = "Do NOT open this link. Close or discard this QR code."
            disclaimer = (
                "Flagged as dangerous by reputation intelligence or high-risk URL indicators."
            )
        elif risk_level == RiskLevel.SUSPICIOUS:
            action = "Proceed with caution. Verify the website through an official source before opening."
            disclaimer = (
                "Warning signals or incomplete checks were found. Do not enter passwords, "
                "OTPs, or payment details unless you trust the destination."
            )
        else:
            action = "Still double-check the domain name before opening or signing in."
            disclaimer = (
                "No known threat was detected by available checks. This is NOT a guarantee "
                "that the website is safe."
            )

        return AnalysisResponse(
            raw_payload=parsed.raw_payload,
            payload_type=PayloadType.WEB_URL,
            type_label=parsed.normalized_type_label,
            risk_level=risk_level,
            risk_label=_RISK_LABELS[risk_level],
            risk_score=risk_score,
            reasons=reasons,
            reputation=reputation.model_dump(mode="json"),
            ml_assessment=ml_assessment,
            url_features=features,
            parsed_metadata=parsed.metadata,
            recommended_action=action,
            disclaimer=disclaimer,
        )

    def _score_url(
        self,
        features: UrlFeatures,
        reputation: ReputationSummary,
        ml_assessment: dict[str, object] | None = None,
    ) -> tuple[RiskLevel, list[str]]:
        reasons: list[str] = []

        # Priority 1: Confirmed malicious reputation MUST always result in DANGEROUS.
        # ML output is strictly advisory and CANNOT downgrade this verdict.
        if reputation.has_malicious_hit:
            for provider in reputation.providers:
                if provider.verdict == ReputationVerdict.MALICIOUS:
                    reasons.append(
                        f"Confirmed malicious by {provider.provider}: {provider.detail or 'threat listed'}."
                    )
            reasons.extend(features.warnings)
            return RiskLevel.DANGEROUS, reasons

        # Priority 2: Strong deterministic high-risk indicators.
        if features.is_obfuscated_ip:
            reasons.extend(features.warnings)
            return RiskLevel.DANGEROUS, reasons

        if features.has_userinfo and (not features.is_https or len(features.suspicious_tokens) >= 1):
            reasons.extend(features.warnings)
            return RiskLevel.DANGEROUS, reasons

        # Priority 3: Suspicious static features.
        suspicious_signals = 0
        if not features.is_https:
            suspicious_signals += 1
        if features.has_ip_literal:
            suspicious_signals += 2
        if features.is_non_public_ip:
            suspicious_signals += 2
        if features.has_punycode:
            suspicious_signals += 2
        if features.has_userinfo:
            suspicious_signals += 2
        if features.has_non_standard_port:
            suspicious_signals += 1
        if features.has_suspicious_encoding:
            suspicious_signals += 2
        if features.is_known_shortener:
            suspicious_signals += 1
        if features.subdomain_count >= 3:
            suspicious_signals += 1
        if features.url_length >= 100:
            suspicious_signals += 1
        if len(features.suspicious_tokens) >= 2:
            suspicious_signals += 2
        elif len(features.suspicious_tokens) == 1:
            suspicious_signals += 1

        reasons.extend(features.warnings)

        if reputation.note:
            reasons.append(reputation.note)

        # Advisory ML signal can raise to SUSPICIOUS, never downgrade DANGEROUS/rules.
        if ml_assessment and ml_assessment.get("advisory_label") == "suspicious":
            prob = ml_assessment.get("malicious_probability")
            reasons.append(
                f"Advisory ML model estimated elevated risk (probability: {prob})."
            )
            suspicious_signals += 1

        if suspicious_signals >= 1:
            return RiskLevel.SUSPICIOUS, reasons

        if not reasons:
            reasons.append("No suspicious static URL patterns were found.")
        return RiskLevel.NO_KNOWN_THREAT, reasons

    def _analyze_payment_uri(self, parsed: ParsedPayload) -> AnalysisResponse:
        details: PaymentDetails = parse_upi_payment_uri(parsed.raw_payload)
        risk_level = RiskLevel.UNKNOWN if details.is_valid else RiskLevel.SUSPICIOUS

        reasons = [details.identity_notice]
        reasons.extend(details.warnings)

        return AnalysisResponse(
            raw_payload=parsed.raw_payload,
            payload_type=PayloadType.PAYMENT_URI,
            type_label="Payment Request (UPI)",
            risk_level=risk_level,
            risk_label=_RISK_LABELS[risk_level] if not details.is_valid else "Verify Recipient",
            reasons=reasons,
            payment_details=details,
            parsed_metadata=parsed.metadata,
            recommended_action=(
                "Confirm the recipient's name and exact amount before approving any payment "
                "in your bank or UPI app."
            ),
            disclaimer=details.identity_notice,
        )

    def _analyze_unsupported_scheme(self, parsed: ParsedPayload) -> AnalysisResponse:
        scheme = (parsed.scheme or "").lower()
        is_high_risk = scheme in _HIGH_RISK_SCHEMES
        risk_level = RiskLevel.DANGEROUS if is_high_risk else RiskLevel.SUSPICIOUS
        return AnalysisResponse(
            raw_payload=parsed.raw_payload,
            payload_type=parsed.payload_type,
            type_label=parsed.normalized_type_label,
            risk_level=risk_level,
            risk_label=_RISK_LABELS[risk_level],
            reasons=parsed.warnings
            or [f"URI scheme '{scheme}:' is not supported for safe inspection."],
            parsed_metadata=parsed.metadata,
            recommended_action=(
                "Do not open this QR code."
                if is_high_risk
                else "Review carefully before taking any action outside QRShield."
            ),
            disclaimer="Unsupported schemes are never automatically executed or fetched.",
        )
