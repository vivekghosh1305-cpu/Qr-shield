"""Advisory Logistic Regression URL classifier (Block 7).

Security rule:
- ML output is strictly advisory. It must NEVER downgrade a confirmed
  malicious reputation hit or override hard safety rules.
- If no trained model artifact is present, returns status `unavailable` honestly.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib

from app.schemas.analysis import UrlFeatures

FEATURE_PIPELINE_VERSION = "url_features_v1"
DEFAULT_MODEL_PATH = Path(__file__).resolve().parents[2] / "ml" / "artifacts" / "model_v1.joblib"

# Canonical ordered numeric vector shared between training and inference.
FEATURE_ORDER: tuple[str, ...] = (
    "is_https",
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "subdomain_count",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "has_ip_literal",
    "is_non_public_ip",
    "is_obfuscated_ip",
    "has_punycode",
    "has_userinfo",
    "has_non_standard_port",
    "has_suspicious_encoding",
    "is_known_shortener",
    "suspicious_token_count",
)


def features_to_vector(features: UrlFeatures) -> list[float]:
    """Convert `UrlFeatures` into the ordered numeric vector expected by the model."""
    return [
        float(features.is_https),
        float(features.url_length),
        float(features.hostname_length),
        float(features.path_length),
        float(features.query_length),
        float(features.subdomain_count),
        float(features.dot_count),
        float(features.hyphen_count),
        float(features.digit_count),
        float(features.has_ip_literal),
        float(features.is_non_public_ip),
        float(features.is_obfuscated_ip),
        float(features.has_punycode),
        float(features.has_userinfo),
        float(features.has_non_standard_port),
        float(features.has_suspicious_encoding),
        float(features.is_known_shortener),
        float(len(features.suspicious_tokens)),
    ]


class MlUrlClassifier:
    """Lazy-loading wrapper around a trained scikit-learn Logistic Regression pipeline."""

    def __init__(self, model_path: Path | None = None) -> None:
        self._model_path = model_path or DEFAULT_MODEL_PATH
        self._loaded = False
        self._model: Any = None
        self._model_version: str = "unavailable"
        self._dataset_notice: str = ""

    def _ensure_loaded(self) -> None:
        if self._loaded:
            return
        self._loaded = True
        if not self._model_path.exists():
            return
        try:
            bundle = joblib.load(self._model_path)
            if isinstance(bundle, dict) and "pipeline" in bundle:
                self._model = bundle["pipeline"]
                self._model_version = str(bundle.get("model_version", "logreg_v1"))
                self._dataset_notice = str(bundle.get("dataset_notice", ""))
        except Exception:
            self._model = None
            self._model_version = "unavailable"

    def predict(self, features: UrlFeatures) -> dict[str, Any]:
        """Return advisory probability metadata for `features`."""
        self._ensure_loaded()
        if self._model is None:
            return {
                "status": "unavailable",
                "model_version": None,
                "feature_version": FEATURE_PIPELINE_VERSION,
                "malicious_probability": None,
                "advisory_label": None,
                "note": "No trained ML model artifact loaded; rule/reputation checks used.",
            }

        vector = [features_to_vector(features)]
        prob = float(self._model.predict_proba(vector)[0][1])
        advisory_label = "suspicious" if prob >= 0.5 else "low_risk_estimate"
        note = "Advisory ML estimate only; cannot override reputation hits."
        if self._dataset_notice:
            note = f"{note} ({self._dataset_notice})"
        return {
            "status": "scored",
            "model_version": self._model_version,
            "feature_version": FEATURE_PIPELINE_VERSION,
            "malicious_probability": round(prob, 4),
            "advisory_label": advisory_label,
            "note": note,
        }
