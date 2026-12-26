"""UPI payment URI parser and safe preview builder (Block 9).

Security rules:
- Preserve exact encoded VPA (`pa`), amount (`am`), and raw parameters.
- Never claim a VPA belongs to a named person unless verified by an authorised
  trusted source (this parser performs zero external verification).
- Never initiate a payment automatically.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from app.schemas.analysis import PaymentDetails

# Basic structural check for a UPI VPA: localpart@handle (no whitespace).
_VPA_RE = re.compile(r"^[A-Za-z0-9._-]{2,256}@[A-Za-z0-9.-]{2,64}$")

_IDENTITY_NOTICE = (
    "Parsing this payment URI does NOT verify the real-world identity of the recipient. "
    "Always verify the payee name and amount inside your bank/UPI app before paying."
)


def parse_upi_payment_uri(raw_payload: str) -> PaymentDetails:
    """Parse a `upi://pay?...` URI into structured preview fields."""
    trimmed = raw_payload.strip()
    warnings: list[str] = []
    is_valid = True

    try:
        parsed = urlsplit(trimmed)
    except ValueError:
        return PaymentDetails(
            is_valid=False,
            warnings=["Payment URI syntax is invalid and cannot be parsed safely."],
            identity_notice=_IDENTITY_NOTICE,
        )

    scheme = parsed.scheme.lower()
    action = (parsed.hostname or "").lower()
    if scheme != "upi" or action != "pay":
        return PaymentDetails(
            scheme=scheme or "unknown",
            action=action or "unknown",
            is_valid=False,
            warnings=["Unsupported or malformed UPI URI. Expected 'upi://pay?...'."],
            identity_notice=_IDENTITY_NOTICE,
        )

    # Extract raw query values without losing percent-encoding for `pn`.
    raw_pairs = _split_raw_query(parsed.query)
    raw_map: dict[str, str] = {}
    duplicate_keys: list[str] = []
    for key, raw_val in raw_pairs:
        norm_key = key.lower()
        if norm_key in raw_map:
            duplicate_keys.append(norm_key)
        else:
            raw_map[norm_key] = raw_val

    # Also decode with parse_qsl for human-readable display fields.
    decoded_map: dict[str, str] = {}
    for key, val in parse_qsl(parsed.query, keep_blank_values=True):
        norm_key = key.lower()
        decoded_map.setdefault(norm_key, val)

    if duplicate_keys:
        warnings.append(
            f"Duplicate payment parameter(s) detected ({', '.join(sorted(set(duplicate_keys)))}). "
            "Different apps may interpret duplicates differently."
        )

    pa_raw = raw_map.get("pa")
    pa_display = unquote_plus(pa_raw) if pa_raw is not None else None
    if not pa_display:
        is_valid = False
        warnings.append("Missing required payee identifier ('pa' / UPI ID).")
    elif not _VPA_RE.match(pa_display):
        is_valid = False
        warnings.append(f"Payee UPI ID ('{pa_display}') does not match a standard VPA format.")

    pn_encoded = raw_map.get("pn")
    pn_display = decoded_map.get("pn")

    amount_raw = decoded_map.get("am")
    if amount_raw is not None and amount_raw != "":
        try:
            amount_dec = Decimal(amount_raw)
            if not amount_dec.is_finite() or amount_dec <= 0:
                is_valid = False
                warnings.append(f"Payment amount ('{amount_raw}') is zero, negative, or invalid.")
        except InvalidOperation:
            is_valid = False
            warnings.append(f"Payment amount ('{amount_raw}') is not a valid number.")
    else:
        amount_raw = None

    currency = decoded_map.get("cu")
    if currency and currency.upper() != "INR":
        warnings.append(f"Currency is specified as '{currency}' (not INR). Review carefully.")

    tn_display = decoded_map.get("tn")
    tr_raw = decoded_map.get("tr")
    mc_raw = decoded_map.get("mc")
    mode_raw = decoded_map.get("mode")
    purpose_raw = decoded_map.get("purpose")

    if not pn_display:
        warnings.append("No payee display name ('pn') is included in this QR code.")
    if amount_raw is None:
        warnings.append("No fixed amount is encoded; verify the amount you enter before paying.")

    return PaymentDetails(
        scheme=scheme,
        action=action,
        payee_address=pa_display,
        payee_name_encoded=pn_encoded,
        payee_name_display=pn_display,
        amount=amount_raw,
        currency=currency,
        transaction_note=tn_display,
        transaction_ref=tr_raw,
        merchant_code=mc_raw,
        mode=mode_raw,
        purpose=purpose_raw,
        is_valid=is_valid,
        identity_verified=False,
        warnings=warnings,
        identity_notice=_IDENTITY_NOTICE,
    )


def _split_raw_query(query: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if not query:
        return pairs
    for part in query.split("&"):
        if not part:
            continue
        if "=" in part:
            key, val = part.split("=", 1)
            pairs.append((key, val))
        else:
            pairs.append((part, ""))
    return pairs
