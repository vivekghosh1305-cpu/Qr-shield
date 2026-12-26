"""Unit tests for Block 9 UPI payment URI parser (using fictional test values only)."""

from __future__ import annotations

from app.services.payment_parser import parse_upi_payment_uri


def test_parses_full_fictional_upi_uri_preserving_encoded_values() -> None:
    raw = "upi://pay?pa=demoshop@example&pn=Demo%20Shop&am=149.50&cu=INR&tn=Order%2042&mc=5411"
    details = parse_upi_payment_uri(raw)

    assert details.is_valid is True
    assert details.identity_verified is False
    assert details.payee_address == "demoshop@example"
    assert details.payee_name_encoded == "Demo%20Shop"
    assert details.payee_name_display == "Demo Shop"
    assert details.amount == "149.50"
    assert details.currency == "INR"
    assert details.transaction_note == "Order 42"
    assert details.merchant_code == "5411"
    assert "does NOT verify" in details.identity_notice


def test_handles_missing_amount_and_name_with_warnings() -> None:
    details = parse_upi_payment_uri("upi://pay?pa=merchant@example")
    assert details.is_valid is True
    assert details.amount is None
    assert details.payee_name_display is None
    assert any("No fixed amount" in w for w in details.warnings)
    assert any("No payee display name" in w for w in details.warnings)


def test_flags_missing_or_invalid_vpa_and_bad_amount() -> None:
    missing_pa = parse_upi_payment_uri("upi://pay?am=10.00")
    assert missing_pa.is_valid is False
    assert any("Missing required payee" in w for w in missing_pa.warnings)

    bad_vpa = parse_upi_payment_uri("upi://pay?pa=not-a-vpa&am=-5")
    assert bad_vpa.is_valid is False
    assert any("standard VPA" in w for w in bad_vpa.warnings)
    assert any("zero, negative, or invalid" in w for w in bad_vpa.warnings)


def test_warns_on_duplicate_parameters_and_non_inr_currency() -> None:
    details = parse_upi_payment_uri(
        "upi://pay?pa=shop@example&am=10&am=9999&cu=USD&pn=Test%20Store"
    )
    assert details.amount == "10"
    assert any("Duplicate payment parameter" in w for w in details.warnings)
    assert any("not INR" in w for w in details.warnings)
