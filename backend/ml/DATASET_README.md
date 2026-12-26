# QRShield ML Dataset & Licensing Guide

> **Important integrity notice:** The bundled `sample_urls.csv` is a **small synthetic offline fixture dataset** using RFC-reserved domains (`.example`, `.invalid`, `example.com`) and fictional paths. It exists purely to make the **training, splitting, evaluation, and serialization pipeline reproducible without browsing active malicious URLs**. Do **not** report metrics measured on `sample_urls.csv` as real-world phishing detection accuracy.

## Replacing with Real Verified Sources (Optional Production / Research Step)
Before training a production or research-grade model, verify current API terms, rate limits, attribution requirements, and licensing for each source:

| Source | Role | Reference |
|---|---|---|
| PhishTank verified phishing feed | Verified phishing URLs (`label=1`) | https://phishtank.org/developer_info.php |
| URLhaus Community API | Known malware-distribution URLs (`label=1`) | https://urlhaus.abuse.ch/api/ |
| Tranco top-domain list (dated snapshot) | Benign domain candidates (`label=0` — note: a top domain does not guarantee every URL path on that domain is safe) | https://tranco-list.eu/ |

## CSV Schema Required by `train_model.py`
```text
url,label,source,collected_at
```
- `url`: Full `http://` or `https://` URL string (never fetched during training).
- `label`: `0` = benign, `1` = malicious.
- `source`: Documented feed/fixture name (e.g., `synthetic_fixture`, `phishtank`, `urlhaus`, `tranco_dated`).
- `collected_at`: ISO-8601 date string (`YYYY-MM-DD`) used for chronological splitting.

## Preprocessing & Anti-Leakage Split
1. Validate URL syntax strictly offline via `extract_url_features()` (drop malformed rows).
2. **De-duplicate** by `normalized_url`.
3. Extract a simple registrable-domain key (`last 2 labels` heuristic; upgrade to `tldextract` + PSL snapshot for production).
4. **Split by time and registrable domain:** newer dates go to the held-out test set, and any test row whose registrable domain also appears in the training set is removed from the test split (or moved to train) to prevent domain leakage.
5. Report **precision, recall, F1, confusion matrix, and false-positive rate** on the held-out set and save both the serialized model and metadata JSON.

## Safety Rule
- Never browse or activate real malicious URLs during development or classroom demos.
- Never allow an ML score to override a confirmed malicious reputation hit.
