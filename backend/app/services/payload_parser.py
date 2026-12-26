"""Deterministic QR payload classifier and structural parser (Block 4).

Security principles:
- Treat all decoded QR strings as untrusted input.
- Never fetch, resolve, open, or execute any payload during classification.
- Always preserve `raw_payload` verbatim in the returned `ParsedPayload`.
- Flag potentially dangerous non-web URI schemes (e.g., `javascript:`, `data:`,
  `file:`, `intent:`) clearly as unsupported.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from app.schemas.analysis import ParsedPayload, PayloadType

# Strict RFC 3986 scheme pattern followed immediately by a non-whitespace
# character (or `//`) so plain English like "Note: hello" stays plain_text.
_URI_SCHEME_RE = re.compile(r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*):(?P<rest>\S.*)$", re.DOTALL)

# Schemes that can execute code, read local files, or trigger risky app intents.
_HIGH_RISK_UNSUPPORTED_SCHEMES = frozenset(
    {"javascript", "vbscript", "data", "file", "intent", "blob", "about"}
)

# Common non-web schemes that are recognized but not opened or fully inspected.
_KNOWN_UNSUPPORTED_SCHEMES = frozenset(
    {"ftp", "ftps", "mailto", "tel", "sms", "smsto", "geo", "market", "itms-apps"}
)

# Payment URI schemes recognized at classification stage (UPI details parsed in Block 9).
_PAYMENT_SCHEMES = frozenset({"upi"})

_TYPE_LABELS: dict[PayloadType, str] = {
    PayloadType.WEB_URL: "Web URL",
    PayloadType.PAYMENT_URI: "Payment URI",
    PayloadType.CONTACT_CARD: "Contact Card",
    PayloadType.WIFI_CONFIG: "Wi-Fi Configuration",
    PayloadType.PLAIN_TEXT: "Plain Text",
    PayloadType.UNSUPPORTED_SCHEME: "Unsupported URI Scheme",
    PayloadType.MALFORMED: "Malformed Payload",
}

_DEFAULT_MAX_LENGTH = 4096


def classify_payload(
    raw_payload: str,
    *,
    max_length: int = _DEFAULT_MAX_LENGTH,
) -> ParsedPayload:
    """Classify a raw QR payload string into a `ParsedPayload` without network I/O."""
    if not isinstance(raw_payload, str):
        return _build_result(
            raw_payload="" if raw_payload is None else str(raw_payload),
            payload_type=PayloadType.MALFORMED,
            is_supported=False,
            warnings=["Payload must be text."],
        )

    if len(raw_payload) > max_length:
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            is_supported=False,
            warnings=[f"Payload exceeds maximum allowed length ({max_length} characters)."],
            metadata={"length": len(raw_payload)},
        )

    trimmed = raw_payload.strip()
    if not trimmed:
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            is_supported=False,
            warnings=["Payload is empty or contains only whitespace."],
        )

    # Check structured non-URI formats first (vCard, MECARD, Wi-Fi).
    upper_trimmed = trimmed.upper()
    if upper_trimmed.startswith("BEGIN:VCARD"):
        return _classify_vcard(raw_payload, trimmed, upper_trimmed)
    if upper_trimmed.startswith("MECARD:"):
        return _classify_mecard(raw_payload, trimmed)
    if upper_trimmed.startswith("WIFI:"):
        return _classify_wifi(raw_payload, trimmed)

    # Check URI schemes (e.g., https://, upi://, javascript:, etc.).
    match = _URI_SCHEME_RE.match(trimmed)
    if match:
        scheme = match.group("scheme").lower()
        rest = match.group("rest")
        return _classify_uri(raw_payload, trimmed, scheme, rest)

    # Catch bare scheme prefixes with nothing after the colon (e.g., "https:", "upi:").
    bare_scheme_match = re.match(r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*):$", trimmed)
    if bare_scheme_match:
        scheme = bare_scheme_match.group("scheme").lower()
        if scheme in {"http", "https"} | _PAYMENT_SCHEMES:
            return _build_result(
                raw_payload=raw_payload,
                payload_type=PayloadType.MALFORMED,
                scheme=scheme,
                is_supported=False,
                warnings=[f"URI scheme '{scheme}:' is missing destination details."],
            )
        if scheme in _HIGH_RISK_UNSUPPORTED_SCHEMES:
            return _build_result(
                raw_payload=raw_payload,
                payload_type=PayloadType.UNSUPPORTED_SCHEME,
                scheme=scheme,
                is_supported=False,
                warnings=[f"Potentially unsafe URI scheme '{scheme}:' is not supported."],
            )

    # Fallback: plain text (never executed or auto-opened).
    warnings: list[str] = []
    if _contains_control_chars(trimmed, allow_newlines=True):
        warnings.append("Payload contains unusual control characters.")

    return _build_result(
        raw_payload=raw_payload,
        payload_type=PayloadType.PLAIN_TEXT,
        is_supported=True,
        warnings=warnings,
        metadata={"length": len(raw_payload)},
    )


def _classify_uri(
    raw_payload: str,
    trimmed: str,
    scheme: str,
    rest: str,
) -> ParsedPayload:
    if _contains_control_chars(trimmed, allow_newlines=False):
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            scheme=scheme,
            is_supported=False,
            warnings=["URI contains unexpected control characters or line breaks."],
        )

    if scheme in {"http", "https"}:
        return _classify_web_url(raw_payload, trimmed, scheme)

    if scheme in _PAYMENT_SCHEMES:
        return _classify_payment_uri(raw_payload, trimmed, scheme)

    if scheme in _HIGH_RISK_UNSUPPORTED_SCHEMES:
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.UNSUPPORTED_SCHEME,
            scheme=scheme,
            is_supported=False,
            warnings=[
                f"Potentially dangerous URI scheme '{scheme}:' is blocked and "
                "will not be opened or analyzed as a web link."
            ],
        )

    if scheme in _KNOWN_UNSUPPORTED_SCHEMES:
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.UNSUPPORTED_SCHEME,
            scheme=scheme,
            is_supported=False,
            warnings=[
                f"Scheme '{scheme}:' is recognized but not supported for "
                "automated risk inspection."
            ],
        )

    # Unknown custom scheme with `://` authority (e.g., `customapp://open`).
    if rest.startswith("//"):
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.UNSUPPORTED_SCHEME,
            scheme=scheme,
            is_supported=False,
            warnings=[
                f"Unknown URI scheme '{scheme}://' is not supported. "
                "Review carefully before trusting it."
            ],
        )

    # Non-`//` word:value without whitespace (e.g., "token:abc123") — treat as plain text
    # rather than silently assuming it's a web URL or unsafe action.
    return _build_result(
        raw_payload=raw_payload,
        payload_type=PayloadType.PLAIN_TEXT,
        is_supported=True,
        warnings=[],
        metadata={"length": len(raw_payload)},
    )


def _classify_web_url(
    raw_payload: str,
    trimmed: str,
    scheme: str,
) -> ParsedPayload:
    if any(ch.isspace() for ch in trimmed):
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            scheme=scheme,
            is_supported=False,
            warnings=["Web URL contains whitespace characters and appears malformed."],
        )

    try:
        parsed = urlsplit(trimmed)
        # Access port to catch invalid port values such as https://example.com:abc
        _ = parsed.port
    except ValueError:
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            scheme=scheme,
            is_supported=False,
            warnings=["Web URL structure is invalid."],
        )

    if not trimmed.lower().startswith(f"{scheme}://") or not parsed.hostname:
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            scheme=scheme,
            is_supported=False,
            warnings=["Web URL is missing a valid hostname."],
        )

    warnings: list[str] = []
    if scheme == "http":
        warnings.append("Uses unencrypted HTTP instead of HTTPS.")
    if parsed.username is not None or parsed.password is not None:
        warnings.append("URL contains embedded userinfo ('@'), which can obscure the true host.")

    return _build_result(
        raw_payload=raw_payload,
        payload_type=PayloadType.WEB_URL,
        scheme=scheme,
        is_supported=True,
        warnings=warnings,
        metadata={
            "hostname": parsed.hostname,
            "has_port": parsed.port is not None,
            "has_query": bool(parsed.query),
        },
    )


def _classify_payment_uri(
    raw_payload: str,
    trimmed: str,
    scheme: str,
) -> ParsedPayload:
    try:
        parsed = urlsplit(trimmed)
    except ValueError:
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            scheme=scheme,
            is_supported=False,
            warnings=["Payment URI structure is invalid."],
        )

    action = (parsed.hostname or "").lower()
    if scheme == "upi" and action != "pay":
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            scheme=scheme,
            is_supported=False,
            warnings=[
                f"Unsupported or malformed UPI action '{action or '(missing)'}'. "
                "Expected 'upi://pay'."
            ],
        )

    return _build_result(
        raw_payload=raw_payload,
        payload_type=PayloadType.PAYMENT_URI,
        scheme=scheme,
        is_supported=True,
        warnings=[
            "Payment URI parsing does not verify the real-world identity of the recipient."
        ],
        metadata={"action": action},
    )


def _classify_vcard(
    raw_payload: str,
    trimmed: str,
    upper_trimmed: str,
) -> ParsedPayload:
    warnings = ["Contact card details are untrusted; review before adding to contacts."]
    if "END:VCARD" not in upper_trimmed:
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            is_supported=False,
            warnings=["vCard payload is missing END:VCARD marker."],
        )

    has_name = bool(re.search(r"^(FN|N):", trimmed, flags=re.IGNORECASE | re.MULTILINE))
    return _build_result(
        raw_payload=raw_payload,
        payload_type=PayloadType.CONTACT_CARD,
        is_supported=True,
        warnings=warnings,
        metadata={"format": "vcard", "has_name_field": has_name},
    )


def _classify_mecard(raw_payload: str, trimmed: str) -> ParsedPayload:
    if not trimmed.endswith(";;"):
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            is_supported=False,
            warnings=["MECARD contact payload is missing terminating ';;'."],
        )

    return _build_result(
        raw_payload=raw_payload,
        payload_type=PayloadType.CONTACT_CARD,
        is_supported=True,
        warnings=["Contact card details are untrusted; review before adding to contacts."],
        metadata={"format": "mecard"},
    )


def _classify_wifi(raw_payload: str, trimmed: str) -> ParsedPayload:
    if not trimmed.endswith(";;"):
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            is_supported=False,
            warnings=["Wi-Fi QR payload is missing terminating ';;'."],
        )

    # Extract only non-secret summary fields; never duplicate Wi-Fi passwords in metadata.
    body = trimmed[5:-2]
    fields = _parse_wifi_fields(body)
    ssid = fields.get("S")
    auth_type = fields.get("T", "nopass").upper()
    is_hidden = fields.get("H", "false").lower() == "true"

    if not ssid:
        return _build_result(
            raw_payload=raw_payload,
            payload_type=PayloadType.MALFORMED,
            is_supported=False,
            warnings=["Wi-Fi QR payload is missing the network name (S: field)."],
        )

    warnings = ["QRShield does not join Wi-Fi networks automatically."]
    if auth_type in {"NOPASS", "NONE", ""}:
        warnings.append("This Wi-Fi network specifies no encryption/password.")
    elif auth_type == "WEP":
        warnings.append("This Wi-Fi network uses weak legacy WEP encryption.")

    return _build_result(
        raw_payload=raw_payload,
        payload_type=PayloadType.WIFI_CONFIG,
        is_supported=True,
        warnings=warnings,
        metadata={
            "ssid": ssid,
            "auth_type": auth_type,
            "has_password": bool(fields.get("P")),
            "hidden": is_hidden,
        },
    )


def _parse_wifi_fields(body: str) -> dict[str, str]:
    """Parse `KEY:VALUE;` pairs while respecting backslash escapes."""
    fields: dict[str, str] = {}
    tokens: list[str] = []
    current: list[str] = []
    escaped = False

    for ch in body:
        if escaped:
            current.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ";":
            tokens.append("".join(current))
            current = []
        else:
            current.append(ch)

    if current:
        tokens.append("".join(current))

    for token in tokens:
        if ":" not in token:
            continue
        key, value = token.split(":", 1)
        if key:
            fields[key.upper()] = value
    return fields


def _contains_control_chars(value: str, *, allow_newlines: bool) -> bool:
    for ch in value:
        code = ord(ch)
        if allow_newlines and ch in {"\n", "\r", "\t"}:
            continue
        if code < 32 or code == 127:
            return True
    return False


def _build_result(
    *,
    raw_payload: str,
    payload_type: PayloadType,
    is_supported: bool,
    scheme: str | None = None,
    warnings: list[str] | None = None,
    metadata: dict[str, object] | None = None,
) -> ParsedPayload:
    return ParsedPayload(
        raw_payload=raw_payload,
        payload_type=payload_type,
        scheme=scheme,
        normalized_type_label=_TYPE_LABELS[payload_type],
        is_supported=is_supported,
        warnings=warnings or [],
        metadata=metadata or {},
    )
