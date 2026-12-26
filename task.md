# QRShield — Task Tracker

**Rule:** Check a task only after it has been implemented and tested. Do not use this file as a wish list of completed work.

## Block 1 — Environment and project setup
- [x] Install/verify Python (`Python 3.15.3` at `/opt/homebrew/bin/python3`).
- [x] Install/verify Flutter SDK (`Flutter 3.50.1`).
- [x] Install Xcode `27.3` + CocoaPods `1.17.0` and Android Studio (SDK `36.0.0`).
- [x] Verify `flutter doctor` for iOS physical-device workflow (Android `cmdline-tools` & Simulator runtime optional unless needed later).
- [x] Create `QRShield/` repository layout (using existing workspace folder `QR Shild/`).
- [x] Initialize Flutter project in `mobile/` (`ios` and `android` platforms).
- [x] Create backend virtual environment (`backend/.venv`).
- [x] Add backend dependencies (pinned in `backend/requirements.txt`).
- [x] Create FastAPI app and health endpoint (`backend/app/main.py`, `backend/app/api/routes/health.py`).
- [x] Run backend checks for `/`, `/health`, and `/docs` (automated `TestClient` checks pass: 3/3).

## Block 2 — Scanner UI
- [x] Select and document maintained Flutter scanner package (`mobile_scanner: ^7.5.1` + `image_picker: ^1.2.4`).
- [x] Build home screen (`mobile/lib/features/home/home_screen.dart`).
- [x] Add camera permission config & denied-permission error UI (`Info.plist`, `AndroidManifest.xml`, `scanner_screen.dart`).
- [x] Implement live QR scan (`mobile/lib/features/scanner/scanner_screen.dart`).
- [x] Add gallery image picker (`image_picker` via `scanner_service.dart`).
- [x] Add scanner result/preview screen (`mobile/lib/features/preview/payload_preview_screen.dart`).
- [x] Test camera and gallery paths on physical iPhone 15 (both verified via screenshots, `--release` mode).

## Block 3 — QR decoding
- [x] Isolate decoding logic (`mobile/lib/features/scanner/scanner_service.dart`).
- [x] Return raw payload only; do not navigate.
- [x] Handle no QR, multiple QR, unreadable image, and unsupported-platform cases.
- [x] Add decoder tests/fixtures (`mobile/test/scanner_service_test.dart`, 6/6 passing; `widget_test.dart`, 2/2 passing).

## Block 4 — Payload classification
- [x] Define supported payload categories (`PayloadType` in `backend/app/schemas/analysis.py`).
- [x] Implement URL classification (`http`/`https`, warns on HTTP and embedded userinfo).
- [x] Implement supported payment URI classification (`upi://pay`, warns identity is not verified).
- [x] Implement vCard/contact classification (`BEGIN:VCARD`/`END:VCARD` and `MECARD:`).
- [x] Implement Wi-Fi configuration classification (`WIFI:...;;`, excludes password from metadata, warns on open/WEP).
- [x] Implement plain-text fallback (avoids misclassifying English sentences with colons).
- [x] Test malformed and unsupported schemes (`backend/app/tests/test_payload_parser.py`, 41/41 backend tests passing).

## Block 5 — URL validation and features
- [x] Validate scheme and hostname (`backend/app/security/url_safety.py`).
- [x] Normalize safely without changing displayed original payload.
- [x] Extract hostname length, subdomain count, path length, suspicious tokens, IP-literal host, punycode, HTTPS flag, and additional lexical/shortener/port/encoding features (`backend/app/services/url_features.py`).
- [x] Add unit tests for each feature and SSRF non-public IP checks (`backend/app/tests/test_url_features.py`, 79/79 backend tests passing).
- [x] Do not fetch arbitrary URLs (pure offline module).

## Block 6 — Reputation connectors
- [x] Document provider endpoints and keep optional keys out of source control (`.env.example`).
- [x] Configure keys via environment variables (`PHISHTANK_API_KEY`, `URLHAUS_AUTH_KEY`).
- [x] Implement provider adapters independently (`phishtank.py`, `urlhaus.py`, `coordinator.py`).
- [x] Add caching, timeouts, and rate limits (`base.py`: `TtlCache`, `SimpleRateLimiter`).
- [x] Mock provider responses in tests (`backend/app/tests/test_reputation.py`).
- [x] Display unavailable/unknown/not_configured provider status honestly.

## Block 7 — ML model
- [x] Document dataset sources, dates, licences, and terms (`backend/ml/DATASET_README.md`).
- [x] Clean and de-duplicate URL data (`backend/ml/train_model.py`).
- [x] Split by registrable domain and time (zero overlap verified: `58 train / 26 held-out test`).
- [x] Build reproducible feature pipeline (`FEATURE_ORDER` in `ml_classifier.py`).
- [x] Train Logistic Regression baseline (`model_v1.joblib`, synthetic fixture notice included).
- [x] Evaluate precision, recall, F1, false-positive rate, and confusion matrix (`model_v1_metadata.json`).
- [x] Save model and feature pipeline version (`logreg_v1` / `url_features_v1`).
- [x] Ensure ML cannot override known-malicious reputation (`test_security_and_ml.py`).

## Block 8 — Risk assessment
- [x] Define transparent risk rules (`backend/app/services/risk_engine.py`).
- [x] Combine reputation and static rules (ML hook ready for Block 7).
- [x] Generate human-readable reasons.
- [x] Add unknown/inconclusive outcome (`Review required` / `Verify Recipient`).
- [x] Test priority of confirmed malicious reputation (`backend/app/tests/test_risk_engine.py`).

## Block 9 — Payment preview
- [x] Define supported payment URI format (`upi://pay?...`).
- [x] Parse payee identifier and amount (`backend/app/services/payment_parser.py`).
- [x] Preserve encoded values (`payee_name_encoded`) alongside decoded display values.
- [x] Handle missing/invalid/duplicate parameters and non-INR currency warnings.
- [x] State that recipient identity is not verified (backend + Flutter `PaymentDetailsCard`).
- [x] Never initiate payment automatically.

## Block 10 — Flutter/backend integration
- [x] Define API request/response schemas (`AnalyzeRequest`, `AnalysisResponse` in `analysis.py`).
- [x] Implement typed API client (`mobile/lib/core/networking/analysis_api_client.dart`).
- [x] Configure development base URL (`http://Viveks-MacBook-Air.local:8000` + in-app settings dialog + `NSLocalNetworkUsageDescription` + `NSAllowsLocalNetworking`).
- [x] Add loading, timeout, retry, and error states (`payload_preview_screen.dart`).
- [x] Complete end-to-end build & deployment to physical iPhone 15 (Block 11 + ML `--release` build redeployed 2026-12-22; 9/9 live `POST /api/v1/analyze` calls returned `200 OK`).

## Block 11 — Local scan history
- [x] Define local schema (`scan_history` table + `scanned_at` index in `scan_history_repository.dart`).
- [x] Store only necessary fields (local-only, no accounts/GPS/cloud sync).
- [x] Add list and detail views (`history_screen.dart`).
- [x] Add delete/clear history controls (per-item delete, clear-all confirmation, save opt-out toggle).
- [x] Test retention and privacy behavior (`mobile/test/history_test.dart`, 3/3 passing).

## Block 12 — Security and evaluation
- [x] Test malformed QR payloads (`test_security_and_ml.py`).
- [x] Test redirect and private-IP defenses (`validate_redirect_target()`).
- [x] Test localhost, private, link-local, and metadata targets (IPv4, IPv6, mapped IPv6, obfuscated IPs).
- [ ] Measure QR decode success rate across lighting/angles (manual field-test table ready in `docs/SUBMISSION_GUIDE.md`).
- [x] Measure precision, recall, and false-positive rate (`evaluation_report.json`; synthetic notice clearly stated).
- [x] Measure payment parsing success (`7/7` fixtures passing).
- [x] Measure backend scan-to-decision processing time (`median 0.016 ms`, `p95 0.128 ms`).
- [x] Record false-positive/false-negative analysis (`docs/SUBMISSION_GUIDE.md`).

## Block 13 — Final submission
- [x] Final source code and setup instructions (`README.md`).
- [x] Dependency versions (`backend/requirements.txt`, `mobile/pubspec.yaml` / `pubspec.lock`).
- [x] System architecture diagram (`docs/SUBMISSION_GUIDE.md`).
- [x] Database design (`docs/SUBMISSION_GUIDE.md`).
- [x] API documentation (`docs/SUBMISSION_GUIDE.md` + live `/docs`).
- [x] Dataset and preprocessing description (`backend/ml/DATASET_README.md`).
- [x] Test cases and measured results (`evaluation_report.json` + `docs/SUBMISSION_GUIDE.md`).
- [x] Screenshots (6 clean fictional-QR screenshots captured from updated iPhone 15 build in `docs/screenshots/`).
- [x] Security, privacy, limitations, and future work (`docs/SUBMISSION_GUIDE.md`).
- [x] Reproducible demo script (`docs/SUBMISSION_GUIDE.md` + `demo_qr_codes/index.html`).
