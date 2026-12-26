# QRShield — Architecture

## 1. High-level architecture

```text
┌─────────────────────────────────────────────┐
│             Flutter Android App             │
│                                             │
│  Camera / Gallery → QR Preview → Result UI  │
│                       │                     │
│                 User confirmation           │
│                       │                     │
│                Local scan history           │
└───────────────────────┬─────────────────────┘
                        │ HTTPS/JSON REST API
                        ▼
┌─────────────────────────────────────────────┐
│                FastAPI Backend              │
│                                             │
│  API routes → Request validation            │
│       │                                     │
│       ▼                                     │
│  Payload/URI parser                         │
│       │                                     │
│       ├── URL feature extractor              │
│       ├── Reputation adapters               │
│       ├── ML classifier                     │
│       └── Risk engine                       │
│                                             │
│  Response schema + evidence/reasons         │
└─────────────────────────────────────────────┘
```

## 2. Component responsibilities

### Flutter client
- Request camera permission only when needed.
- Scan QR codes and import images.
- Display the exact decoded payload in a safe preview.
- Send only the data required for analysis.
- Render risk level, evidence, and limitations.
- Require explicit confirmation before opening an external URL.
- Parse/display payment preview without initiating payment.
- Store scan history locally and provide deletion controls.

### FastAPI backend
- Expose versioned API routes.
- Validate request sizes and input schemas.
- Classify and parse QR payloads.
- Extract static URL features.
- Query configured reputation providers through separate adapters.
- Run an optional trained model.
- Produce an explainable risk assessment.
- Avoid retaining raw payloads unless explicitly required.

### Risk engine
Suggested decision priority:
1. Confirmed malicious reputation → Dangerous.
2. Strong deterministic dangerous indicators → Dangerous or Suspicious according to documented rule.
3. Multiple concerning indicators or inconclusive checks → Suspicious.
4. No known threat detected → show that wording, not a guarantee of safety.

A machine-learning prediction must not downgrade a confirmed malicious reputation result.

## 3. Suggested backend layout

```text
backend/
├── app/
│   ├── main.py
│   ├── api/
│   │   └── routes/
│   │       ├── health.py
│   │       └── analyze.py
│   ├── core/
│   │   └── config.py
│   ├── schemas/
│   │   └── analysis.py
│   ├── services/
│   │   ├── payload_parser.py
│   │   ├── url_features.py
│   │   ├── reputation/
│   │   │   ├── phishtank.py
│   │   │   └── urlhaus.py
│   │   ├── ml_classifier.py
│   │   └── risk_engine.py
│   ├── security/
│   │   └── url_safety.py
│   └── tests/
├── requirements.txt
└── .env.example
```

## 4. Suggested Flutter layout

```text
mobile/lib/
├── main.dart
├── app.dart
├── core/
│   ├── config/
│   └── networking/
├── features/
│   ├── scanner/
│   │   ├── scanner_screen.dart
│   │   └── scanner_service.dart
│   ├── preview/
│   │   └── payload_preview_screen.dart
│   ├── results/
│   │   └── risk_result_screen.dart
│   ├── payment/
│   │   └── payment_preview_screen.dart
│   └── history/
│       └── history_screen.dart
└── shared/
    ├── models/
    └── widgets/
```

## 5. Initial API contract (proposed)

### `GET /health`
Returns backend health status.

### `POST /api/v1/analyze`
Example request:
```json
{
  "payload": "https://example.com/path",
  "source": "qr_scan"
}
```

Example response (illustrative contract, not a real scan result):
```json
{
  "payload_type": "web_url",
  "display_value": "https://example.com/path",
  "risk_level": "unknown",
  "risk_score": null,
  "reasons": [],
  "reputation": {
    "status": "not_checked"
  },
  "disclaimer": "No assessment has been completed."
}
```

The final schema should be implemented and tested in the API schema module. Do not treat this example as an actual safety verdict.

## 6. Security architecture
- Use HTTPS in deployed environments.
- Enforce request body and string-length limits.
- Never auto-navigate to payloads.
- Do not fetch arbitrary URLs by default.
- Prefer provider reputation lookups and static feature extraction.
- If redirect inspection is implemented, isolate it and apply SSRF defenses:
  - Resolve and validate every destination IP.
  - Block loopback, private, link-local, multicast, reserved, and cloud metadata ranges.
  - Revalidate every redirect destination.
  - Cap redirects, response bytes, content types, and timeouts.
  - Prevent DNS rebinding by binding validation to the actual connection destination.
  - Never download or execute files.
- Treat provider responses as untrusted data.
- Keep API keys in environment variables.
- Redact secrets and sensitive payloads from logs.

## 7. Data and ML architecture
- Candidate features: hostname length, subdomain count, path length, suspicious tokens, IP-literal host, punycode, HTTPS flag, and redirect count where safely obtained.
- Use verified malicious URL sources and documented benign-domain sources.
- De-duplicate data.
- Split by registrable domain and time to reduce leakage.
- Keep a separately labelled QR test set.
- Report precision, recall, F1, confusion matrix, and false-positive rate.
- Never use active malicious URLs as student browsing targets.

## 8. Persistence
- Initial local history: SQLite on the device.
- Store only necessary metadata.
- Provide delete/clear controls and document retention behavior.
- Do not add accounts or server-side history unless the project scope changes.

## 9. Deployment
Develop and test locally first. Docker and a cloud instance are later deployment tasks, not prerequisites for the first working prototype.
