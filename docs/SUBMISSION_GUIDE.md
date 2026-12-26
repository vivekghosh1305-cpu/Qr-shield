# QRShield — Capstone Submission Guide & Technical Report Reference

## 1. System Architecture

```mermaid
flowchart LR
    U["User (iPhone / Android)"] --> M["Flutter App (mobile/)"]
    M --> S["Camera / Gallery Decoder (mobile_scanner + image_picker)"]
    S --> P["Safe Raw Preview (no auto-open)"]
    P --> H["Local SQLite History (sqflite)"]
    P -->|"POST /api/v1/analyze (JSON)"| A["FastAPI Backend (backend/)"]
    A --> C["Payload Classifier (payload_parser.py)"]
    C --> U1["URL Validator & SSRF Guard (url_safety.py)"]
    C --> PAY["UPI Payment Parser (payment_parser.py)"]
    U1 --> F["Static URL Features (url_features.py)"]
    F --> R["Reputation Adapters (PhishTank / URLhaus)"]
    F --> ML["Advisory ML Classifier (Logistic Regression)"]
    R --> E["Explainable Risk Engine (risk_engine.py)"]
    ML --> E
    PAY --> E
    E -->|"Risk Level + Plain-English Reasons + Payment Card"| P
```

## 2. Local Database Design (On-Device SQLite)

QRShield intentionally keeps scan history **local only** (no accounts, no server-side scan storage, toggleable opt-out via `SharedPreferences`).

```mermaid
erDiagram
    SCAN_HISTORY {
        integer id PK "AUTOINCREMENT"
        text raw_payload "Exact decoded QR text"
        text payload_type "web_url | payment_uri | wifi_config | contact_card | plain_text | unsupported_scheme | malformed"
        text type_label "Plain-language label"
        text risk_level "dangerous | suspicious | no_known_threat | unknown"
        text risk_label "User-facing verdict label"
        text source "camera | gallery"
        text scanned_at "ISO-8601 timestamp"
    }
```

Index: `idx_scan_history_scanned_at` on `scanned_at DESC`.  
Retention controls: users can pause saving (`Save scans locally` toggle), delete individual items, or clear all records permanently from `HistoryScreen`.

## 3. REST API Documentation

Interactive OpenAPI documentation is automatically served at `GET /docs`.

### `GET /`
Returns service metadata (`service`, `version`, `status`, `docs`, `health`).

### `GET /health`
Returns service health (`{"status": "ok", "service": "QRShield API", "version": "0.1.0", "environment": "development"}`).

### `POST /api/v1/analyze`
Classifies and assesses a raw decoded QR payload without opening or fetching it.

Request:
```json
{
  "payload": "upi://pay?pa=demoshop@example&pn=Demo%20Coffee%20Shop&am=149.50&cu=INR",
  "source": "camera"
}
```

Response fields (`AnalysisResponse`, `api_version: "v1"`):
- `raw_payload` — exact decoded text preserved verbatim
- `payload_type` / `type_label` — detected category
- `risk_level` / `risk_label` — `dangerous`, `suspicious`, `no_known_threat`, or `unknown`
- `risk_score` — optional advisory ML malicious probability (`0.0–1.0`)
- `reasons` — plain-language evidence list
- `reputation` — honest provider summary (`malicious`, `no_match`, `partial`, `not_configured`, `unavailable`)
- `ml_assessment` — advisory Logistic Regression metadata
- `url_features` — extracted offline URL features (for `web_url`)
- `payment_details` — parsed UPI fields + `identity_verified: false` (for `payment_uri`)
- `recommended_action` & `disclaimer`

Validation: `payload` must be 1–4096 characters (HTTP `422` otherwise).

## 4. Dataset, Licensing & ML Pipeline

See [backend/ml/DATASET_README.md](../backend/ml/DATASET_README.md) for full details.

- **Bundled data:** `backend/ml/sample_urls.csv` — **84 unique synthetic offline fixture URLs** using RFC-reserved domains (`.example`, `.invalid`, `example.com`). Zero live malicious URLs are stored or browsed.
- **Anti-leakage split:** Chronological cutoff + registrable-domain isolation (`58 train` / `26 held-out test`, zero domain overlap).
- **Model:** scikit-learn `StandardScaler` + `LogisticRegression(random_state=42, max_iter=1000)` over 18 static URL features (`url_features_v1`).
- **Override guarantee:** ML is strictly advisory. Tests confirm a `0.01` ML probability cannot downgrade a confirmed malicious reputation hit (`RiskLevel.DANGEROUS`).
- **Production sources to verify before real-world training:** PhishTank, URLhaus Community API, Google Safe Browsing API (optional), and dated Tranco top-domain list.

## 5. Measured Evaluation Results & Error Analysis

Generated via `backend/.venv/bin/python backend/ml/evaluate_suite.py` (artifact saved at `backend/ml/artifacts/evaluation_report.json`):

| Evaluation | Measured Result | Notes |
|---|---|---|
| Backend automated tests (`pytest`) | **130 passed, 0 failed** (1 non-blocking Starlette `httpx2` deprecation warning) | Includes parser, URL features, SSRF/redirect guards, reputation mocks, ML safety, payment parser, and API tests |
| Flutter tests (`flutter test`) | **15 passed, 0 failed** | Includes QR decoder, API client, history repository, and widget tests |
| Payment URI fixture parsing | **7 / 7 (100%)** | Valid, missing name/amount, missing/invalid VPA, negative amount, duplicate `am=` + `USD`, `upi://collect` |
| Unfamiliar benign false positives (rule engine, offline) | **1 / 5 (20%)** | `https://robotics-lab.example/login` flagged `suspicious` solely due to the legitimate keyword `login` (classic lexical false positive — reputation feeds and user context help reduce this) |
| ML held-out split *(synthetic fixture only)* | **Precision 1.0, Recall 1.0, F1 1.0, FPR 0.0** (`TN=13, FP=0, FN=0, TP=13`) | **NOT real-world accuracy** — validates pipeline reproducibility only |
| Backend `RiskEngine` steady-state latency (50 offline runs) | **Median 0.016 ms · p95 0.128 ms · Max 0.138 ms** | Excludes camera decode time, Wi-Fi RTT, and external API latency |
| Camera QR decode rate (lighting / angle / quality) | **Manual physical-device test required** | Not fabricated; record measured counts on your test device table below |

### Manual Field-Test Table (Fill During Physical Testing)
| Condition | Attempts | Successful Decodes | Notes |
|---|---|---|---|
| Bright indoor, straight angle | — | — | — |
| Low light / flash | — | — | — |
| Angled (~30–45°) | — | — | — |
| Gallery screenshot | — | — | — |

## 6. Security, Privacy, Limitations & Future Work

- **Security:** Never auto-opens URLs or initiates payments; explicit confirmation dialog for external web links; blocks dangerous schemes (`javascript:`, `data:`, `file:`, `intent:`, `vbscript:`); validates URLs and blocks loopback, private, link-local, multicast, reserved, unspecified, IPv4-mapped IPv6, obfuscated numeric IPs, and cloud-metadata addresses (`169.254.169.254`, `fd00:ec2::254`); caps redirects at 5 hops; API keys live solely in `.env` excluded by `.gitignore`.
- **Privacy:** Minimal local SQLite storage with opt-out toggle and single/bulk delete. No user accounts or cloud sync. Wi-Fi passwords are not duplicated into summary metadata. Use fictional QR codes for report screenshots.
- **Limitations:** Cannot verify real-world ownership of a UPI VPA (requires authorised NPCI/bank systems); lexical keyword heuristics can flag legitimate `/login` pages on unfamiliar domains; bundled ML model is trained on synthetic fixtures; live reputation feeds require API keys and fair-use compliance.
- **Future work:** Train on dated, licensed real-world datasets (Tranco + PhishTank + URLhaus); add optional XGBoost comparison; isolated redirect-follower microservice with pinned DNS resolution; local-language warning messages; QR tamper reporting; organisation allowlists.

## 7. Reproducible Demo Script

Open [demo_qr_codes/index.html](../demo_qr_codes/index.html) on your Mac while FastAPI runs on `0.0.0.0:8000`, then scan with QRShield on your iPhone:

1. **Safe sample URL (`01_safe_url.png`)** — shows `No known threat detected` with explicit caveat that it is not a guarantee of safety.
2. **Fictional phishing-like URL (`02_phishing_like_url.png`)** — shows `Suspicious` with plain-English reasons (HTTP, lure keywords, deep subdomains, double encoding).
3. **Fictional UPI payment (`03_fictional_upi_payment.png`)** — shows `Verify Recipient`, decoded payee name (`Demo Coffee Shop`), VPA (`demoshop@example`), amount (`INR 149.50`), and `"Identity NOT verified"`.
4. **Bonus tampered payment (`06_suspicious_fake_upi.png`)** — flags duplicate `am=` amounts, missing display name, and non-INR (`USD`) currency.
5. **Bonus dangerous scheme (`05_dangerous_scheme.png`)** — `javascript:alert(1)` shows `Dangerous` and is blocked from opening.
6. **Scan History** — tap the clock icon on HomeScreen to review saved entries, toggle local saving off/on, or delete/clear history.
