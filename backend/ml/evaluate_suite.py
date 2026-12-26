"""Controlled offline evaluation script (Block 12).

Measures actual metrics on controlled offline fixtures:
- UPI payment URI parsing correctness across valid, missing, duplicate, and invalid cases.
- Backend RiskEngine latency (median & p95 ms) for offline payload analysis.
- Copies held-out ML metrics from `model_v1_metadata.json` with explicit synthetic-data notice.

Run from repository root:
    backend/.venv/bin/python backend/ml/evaluate_suite.py
"""

from __future__ import annotations

import json
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.schemas.analysis import RiskLevel  # noqa: E402
from app.services.payment_parser import parse_upi_payment_uri  # noqa: E402
from app.services.reputation.coordinator import ReputationCoordinator  # noqa: E402
from app.services.reputation.phishtank import PhishTankAdapter  # noqa: E402
from app.services.reputation.urlhaus import UrlHausAdapter  # noqa: E402
from app.services.risk_engine import RiskEngine  # noqa: E402


def evaluate_payment_fixtures() -> dict:
    fixtures = [
        ("upi://pay?pa=demoshop@example&pn=Demo%20Shop&am=149.50&cu=INR", True, False),
        ("upi://pay?pa=merchant@example", True, True),  # missing name/amount warnings
        ("upi://pay?am=50.00", False, True),  # missing pa
        ("upi://pay?pa=not-a-vpa&am=50", False, True),  # invalid VPA
        ("upi://pay?pa=shop@example&am=-10&cu=INR", False, True),  # negative amount
        ("upi://pay?pa=shop@example&am=10&am=9999&cu=USD", True, True),  # duplicate + non-INR warnings
        ("upi://collect?pa=shop@example", False, True),  # unsupported action
    ]
    passed = 0
    details = []
    for uri, expected_valid, expect_warnings in fixtures:
        parsed = parse_upi_payment_uri(uri)
        ok = (parsed.is_valid == expected_valid) and (
            (len(parsed.warnings) > 0) == expect_warnings
        )
        if ok:
            passed += 1
        details.append(
            {
                "uri": uri,
                "expected_valid": expected_valid,
                "actual_valid": parsed.is_valid,
                "warning_count": len(parsed.warnings),
                "passed": ok,
            }
        )
    return {
        "total": len(fixtures),
        "passed": passed,
        "accuracy": round(passed / len(fixtures), 4),
        "cases": details,
    }


def evaluate_unfamiliar_benign_fp() -> dict:
    engine = RiskEngine(
        reputation_coordinator=ReputationCoordinator(
            providers=[PhishTankAdapter(api_key=""), UrlHausAdapter(auth_key="")]
        )
    )
    unfamiliar_benign = [
        "https://small-bakery.example/menu",
        "https://local-library.example/events",
        "https://pottery-club.example/schedule",
        "https://community-garden.example/volunteer",
        "https://robotics-lab.example/login",  # Expected edge case: contains 'login'
    ]
    flagged = []
    for url in unfamiliar_benign:
        res = engine.analyze(url)
        if res.risk_level in {RiskLevel.SUSPICIOUS, RiskLevel.DANGEROUS}:
            flagged.append({"url": url, "risk_level": res.risk_level.value, "reasons": res.reasons})
    return {
        "total": len(unfamiliar_benign),
        "flagged_count": len(flagged),
        "false_positive_rate": round(len(flagged) / len(unfamiliar_benign), 4),
        "flagged_cases": flagged,
    }


def evaluate_latency() -> dict:
    engine = RiskEngine(
        reputation_coordinator=ReputationCoordinator(
            providers=[PhishTankAdapter(api_key=""), UrlHausAdapter(auth_key="")]
        )
    )
    samples = [
        "https://example.com/qrshield-demo",
        "http://fake-bank.login.verify.example.invalid/upi/kyc?redirect=%252fhome",
        "upi://pay?pa=demoshop@example&pn=Demo%20Shop&am=149.50&cu=INR",
        "WIFI:T:nopass;S:FreeDemoCafe;;",
        "javascript:alert(1)",
    ]
    # Warm up lazy ML model loading once before measuring steady-state latency.
    engine.analyze(samples[0])

    timings_ms: list[float] = []
    for _ in range(10):
        for payload in samples:
            start = time.perf_counter()
            engine.analyze(payload)
            timings_ms.append((time.perf_counter() - start) * 1000.0)

    ordered = sorted(timings_ms)
    p95_idx = min(len(ordered) - 1, int(len(ordered) * 0.95))
    return {
        "runs": len(timings_ms),
        "median_ms": round(statistics.median(ordered), 3),
        "p95_ms": round(ordered[p95_idx], 3),
        "max_ms": round(ordered[-1], 3),
        "note": "Offline backend RiskEngine time only (excludes camera decode & Wi-Fi RTT).",
    }


def main() -> None:
    artifacts_dir = Path(__file__).resolve().parent / "artifacts"
    ml_meta_path = artifacts_dir / "model_v1_metadata.json"
    ml_metadata = (
        json.loads(ml_meta_path.read_text(encoding="utf-8"))
        if ml_meta_path.exists()
        else {"status": "missing"}
    )

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "ml_held_out_synthetic": ml_metadata,
        "payment_uri_fixtures": evaluate_payment_fixtures(),
        "unfamiliar_benign_false_positives": evaluate_unfamiliar_benign_fp(),
        "backend_analysis_latency": evaluate_latency(),
        "camera_qr_decode_rate": {
            "status": "manual_field_test_required",
            "note": (
                "Lighting, angle, and image-quality QR decode success rate must be "
                "measured manually on physical devices; no numbers are fabricated here."
            ),
        },
    }

    out_path = artifacts_dir / "evaluation_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
