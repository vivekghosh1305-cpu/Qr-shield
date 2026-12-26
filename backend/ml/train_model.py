"""Reproducible Logistic Regression training pipeline (Block 7).

Features:
- Offline feature extraction via `app.services.url_features` (no network calls).
- Deduplication by `normalized_url`.
- Chronological + registrable-domain-isolated train/test split to prevent leakage.
- Saves versioned `.joblib` bundle and JSON evaluation metadata.

Run from repository root:
    backend/.venv/bin/python backend/ml/train_model.py
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.security.url_safety import UrlValidationError  # noqa: E402
from app.services.ml_classifier import FEATURE_ORDER, FEATURE_PIPELINE_VERSION, features_to_vector  # noqa: E402
from app.services.url_features import extract_url_features  # noqa: E402


def _registrable_domain(hostname: str, *, is_ip: bool = False) -> str:
    """Simple registrable-domain key (last 2 labels) for leakage-resistant splitting."""
    if is_ip:
        return hostname.lower()
    parts = hostname.lower().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return hostname.lower()


def load_and_prepare(csv_path: Path) -> list[dict]:
    """Load, validate, extract features, and deduplicate rows from CSV."""
    seen_urls: set[str] = set()
    rows: list[dict] = []
    skipped = 0

    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for raw in reader:
            url = (raw.get("url") or "").strip()
            label_str = (raw.get("label") or "").strip()
            collected_at = (raw.get("collected_at") or "").strip()
            source = (raw.get("source") or "unknown").strip()
            if label_str not in {"0", "1"} or not url:
                skipped += 1
                continue
            try:
                features = extract_url_features(url)
            except UrlValidationError:
                skipped += 1
                continue

            if features.normalized_url in seen_urls:
                continue
            seen_urls.add(features.normalized_url)
            rows.append(
                {
                    "normalized_url": features.normalized_url,
                    "domain_key": _registrable_domain(
                        features.hostname, is_ip=features.has_ip_literal
                    ),
                    "collected_at": collected_at or "1970-01-01",
                    "source": source,
                    "label": int(label_str),
                    "vector": features_to_vector(features),
                }
            )

    print(f"Loaded {len(rows)} unique valid URLs (skipped {skipped} invalid/malformed rows).")
    return rows


def split_by_time_and_domain(rows: list[dict], *, test_cutoff: str | None = None) -> tuple[list[dict], list[dict]]:
    """Chronological split enforcing zero registrable-domain overlap with train."""
    ordered = sorted(rows, key=lambda r: r["collected_at"])
    if test_cutoff is None:
        cutoff_idx = max(1, int(len(ordered) * 0.7))
        test_cutoff = ordered[cutoff_idx]["collected_at"]

    train_rows = [r for r in ordered if r["collected_at"] < test_cutoff]
    train_domains = {r["domain_key"] for r in train_rows}

    candidate_test = [r for r in ordered if r["collected_at"] >= test_cutoff]
    test_rows = [r for r in candidate_test if r["domain_key"] not in train_domains]
    dropped_overlap = len(candidate_test) - len(test_rows)
    if dropped_overlap:
        print(f"Dropped {dropped_overlap} overlapping-domain row(s) from test split to prevent leakage.")
    return train_rows, test_rows


def train_and_save(csv_path: Path, output_dir: Path, *, model_version: str = "logreg_v1") -> dict:
    rows = load_and_prepare(csv_path)
    train_rows, test_rows = split_by_time_and_domain(rows)

    x_train = [r["vector"] for r in train_rows]
    y_train = [r["label"] for r in train_rows]
    x_test = [r["vector"] for r in test_rows]
    y_test = [r["label"] for r in test_rows]

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(random_state=42, max_iter=1000)),
        ]
    )
    pipeline.fit(x_train, y_train)

    y_pred = pipeline.predict(x_test)
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    sources = sorted({r["source"] for r in rows})
    is_synthetic = sources == ["synthetic_fixture"]
    dataset_notice = (
        "Trained on synthetic offline fixture data — NOT real-world accuracy."
        if is_synthetic
        else f"Trained on sources: {', '.join(sources)}."
    )

    metrics = {
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "model_v1.joblib"
    metadata_path = output_dir / "model_v1_metadata.json"

    metadata = {
        "model_version": model_version,
        "feature_pipeline_version": FEATURE_PIPELINE_VERSION,
        "feature_order": list(FEATURE_ORDER),
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_path": str(csv_path.name),
        "sources": sources,
        "is_synthetic_fixture": is_synthetic,
        "dataset_notice": dataset_notice,
        "counts": {
            "total_unique": len(rows),
            "train": len(train_rows),
            "held_out_test": len(test_rows),
            "test_benign": sum(1 for y in y_test if y == 0),
            "test_malicious": sum(1 for y in y_test if y == 1),
        },
        "metrics_held_out": metrics,
    }

    joblib.dump(
        {
            "pipeline": pipeline,
            "model_version": model_version,
            "feature_pipeline_version": FEATURE_PIPELINE_VERSION,
            "dataset_notice": dataset_notice,
        },
        model_path,
    )
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    print(f"Saved model:    {model_path}")
    print(f"Saved metadata: {metadata_path}")
    print(f"Held-out metrics ({dataset_notice}): {json.dumps(metrics, indent=2)}")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(description="Train QRShield Logistic Regression baseline.")
    parser.add_argument(
        "--input",
        type=Path,
        default=Path(__file__).resolve().parent / "sample_urls.csv",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "artifacts",
    )
    args = parser.parse_args()
    train_and_save(args.input, args.output_dir)


if __name__ == "__main__":
    main()
