# QRShield — Development Progress

## Current status
**Overall state:** All 13 implementation blocks are built and verified in code, automated tests (`130/130` backend tests, `15/15` Flutter tests, `flutter analyze` clean), and live physical **iPhone 15** `--release` testing (Block 11 + ML build deployed, `9/9` `POST /api/v1/analyze` calls returned `200 OK`, 6 clean fictional screenshots saved in `docs/screenshots/`). FastAPI is running on `http://0.0.0.0:8000`. **Only 1 task remains:** manual camera decode-rate field-test numbers in `docs/SUBMISSION_GUIDE.md` (plus optional History / tampered-UPI screenshots and demo video).  
**Current block:** Block 13 — Final submission (code & technical docs complete).  
**Next block:** Manual final demo recording and capstone submission packaging.

## Block status

| Block | Status | Evidence / notes |
|---|---|---|
| 1. Environment and setup | Complete | Backend `.venv`, pinned `requirements.txt`, `pytest` passing; Flutter `3.50.1`, Xcode `27.3`, CocoaPods `1.17.0`, `mobile/` initialized and deployed to physical iPhone 15 (`com.vivekghosh.qrshield`, team `G64Z3FWBMK`). |
| 2. Flutter scanner UI | Complete | Verified on physical iPhone 15 (`--release` build: `29.3s`, install `2.5s`). Both **Camera Scan** and **Gallery Image** paths decoded QR payloads and displayed the safe preview screen cleanly. |
| 3. QR decoding | Complete | Isolated in `QrScannerService`; verified via 6/6 unit tests and live iPhone 15 camera + gallery scans (raw `upi://pay?...` payloads displayed verbatim with zero auto-navigation). |
| 4. Payload classification | Complete | Implemented `PayloadType`/`ParsedPayload` in `backend/app/schemas/analysis.py` and `classify_payload()` in `backend/app/services/payload_parser.py`. Verified via 38 parser tests. |
| 5. URL validation/features | Complete | Implemented `validate_and_normalize_url()` / SSRF IP checks (`backend/app/security/url_safety.py`), `extract_url_features()` (`backend/app/services/url_features.py`), and `ValidatedUrl`/`UrlFeatures` schemas. Verified via 38 new tests. |
| 6. Reputation connectors | Complete | Implemented `base.py` (TTL cache + rate limiter), `phishtank.py`, `urlhaus.py`, and `coordinator.py`. Runs cleanly without API keys (`not_configured`). Mocked tests passing. |
| 7. ML model | Complete | Synthetic fixture dataset (`backend/ml/sample_urls.csv`, 84 unique URLs), `DATASET_README.md`, `train_model.py` (chronological + domain-isolated split, Logistic Regression pipeline), saved `model_v1.joblib` + `model_v1_metadata.json`, and advisory `MlUrlClassifier` wired into `RiskEngine`. Cannot override malicious reputation hits. |
| 8. Risk assessment | Complete | Implemented `RiskEngine` (`backend/app/services/risk_engine.py`) with 3-tier risk labels (`dangerous`, `suspicious`, `no_known_threat` + `unknown`), plain-English reasons, advisory ML hook, and non-downgradeable malicious reputation priority. |
| 9. Payment preview | Complete | Implemented `parse_upi_payment_uri()` (`backend/app/services/payment_parser.py`) preserving encoded/decoded values, checking VPA/amount/duplicates, and explicitly stating identity is not verified. Flutter `PaymentDetailsCard` added. |
| 10. Flutter/API integration | Complete | Implemented `POST /api/v1/analyze`, `AppConfig`, `AnalysisApiClient`, `RiskResultPanel`, `PaymentDetailsCard`, and explicit-confirm `url_launcher`. Latest Block 11 + ML `--release` build redeployed to Vivek's iPhone 15 (`com.vivekghosh.qrshield`, 18.2 MB) and verified live (`9/9` `POST /api/v1/analyze` calls returned `200 OK` over USB link-local `169.254.42.160`). |
| 11. Local history | Complete | Implemented `ScanHistoryEntry`, `SqliteScanHistoryRepository` (`sqflite`), `InMemoryScanHistoryRepository`, `HistoryScreen` (opt-out toggle, delete, clear all), and auto-save hook in `PayloadPreviewScreen`. `history_test.dart` passes (`3/3`). |
| 12. Security and evaluation | Complete | Added `validate_redirect_target()` SSRF/hop guards, `test_security_and_ml.py` (`130/130` backend tests passing), and `backend/ml/evaluate_suite.py` (`evaluation_report.json`: payment `7/7`, unfamiliar benign FP `1/5`, offline latency median `0.016 ms` / p95 `0.128 ms`). Manual physical camera decode-rate table documented for user completion. |
| 13. Final submission | Complete (field-test table pending) | Added `backend/Dockerfile`, `.dockerignore`, pinned `backend/requirements.txt`, updated `README.md`, created `docs/SUBMISSION_GUIDE.md`, 6 fictional demo QR PNGs + `demo_qr_codes/index.html`, and 6 clean iPhone 15 screenshots in `docs/screenshots/`. |

## Decisions recorded
- Client: Flutter (user has Mac + iPhone, so iOS-first development with cross-platform Android compatibility is recommended; confirm college `.apk` requirement if any).
- Backend: Python + FastAPI.
- QR decoding: Google ML Kit Barcode Scanning or ZXing (or cross-platform Flutter scanner package such as `mobile_scanner`); choose and pin a maintained package during Block 2/3.
- ML baseline: Logistic Regression (XGBoost optional later per project guide).
- Local storage: SQLite.
- Build method: separate modules and blocks; test and confirm each block before proceeding.
- URLs must never open automatically.
- Payment URI parsing does not verify recipient identity.

## Block 1 verification record
Updated 2026-12-19:
- Python version: `Python 3.15.3` (`/opt/homebrew/bin/python3`)
- Homebrew: `/opt/homebrew/bin/brew`
- Xcode developer path: `/Applications/Xcode.app/Contents/Developer` (`Xcode 27.3`, `Build 27C47`)
- CocoaPods (`pod`): `1.17.0` (`/opt/homebrew/bin/pod`)
- Android Studio: installed (`/Applications/Android Studio.app`, Android SDK `36.0.0`)
- Flutter version: `3.50.1` (Channel stable, macOS 27.2 darwin-arm64)
- `flutter doctor` result: `[✓]` Flutter, Chrome, Connected device (2), Network; `[!]` Android toolchain (`cmdline-tools` missing, license status unknown); `[!]` Xcode (`Unable to get list of installed Simulator runtimes.`)
- Flutter project initialized: `flutter create --org com.qrshield --project-name qrshield --platforms=ios,android mobile` → `Wrote 75 files.`
- Backend dependency installation: Passed in `backend/.venv` (`fastapi==0.168.3`, `uvicorn[standard]==0.58.0`, `pydantic==2.14.4`, `python-dotenv==1.2.4`, `pytest==9.2.0`, `httpx==0.29.0`)
- Automated smoke tests: `backend/.venv/bin/pytest -c backend/pyproject.toml backend/app/tests -v` → `3 passed, 1 warning in 0.52s`
- FastAPI live server startup result: not yet started interactively by user
- `/` endpoint: `200 OK` via `TestClient` (returns `service`, `version`, `status`, `docs`, `health`)
- `/health` endpoint: `200 OK` via `TestClient` (returns `status: ok`, `service`, `version`, `environment`)
- `/docs` endpoint: `200 OK` via `TestClient`
- Errors and fixes:
  - Warning during pytest: `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` (non-blocking; revisit if upgrading later).
  - Mobile tooling (`flutter`, full Xcode, `pod`) is not yet installed.
- Confirmed by user: No

## Change log
- Initial documentation set created.
- 2026-12-19: Added `.gitignore`, `README.md`, and Block 1 FastAPI skeleton under `backend/` (`app/main.py`, `app/core/config.py`, `app/api/routes/health.py`, package placeholders matching `architecture.md`, `.env.example`, `pyproject.toml`, pinned `requirements.txt`, and `app/tests/test_health.py`). Created `backend/.venv`, installed dependencies, and verified 3 passing tests.
- 2026-12-19: Verified Xcode `27.3`, CocoaPods `1.17.0`, Android Studio, and Flutter `3.50.1`. Initialized cross-platform Flutter project (`ios`, `android`) in `mobile/`. Recorded remaining 2 `flutter doctor` items (iOS Simulator runtime, Android `cmdline-tools` + licenses).
- 2026-12-19: User selected iOS as primary target. Added `mobile_scanner: ^7.5.1` and `image_picker: ^1.2.4` in `mobile/`. Configured iOS (`NSCameraUsageDescription`, `NSPhotoLibraryUsageDescription`, display name `QRShield`) and Android (`CAMERA` permission, label `QRShield`). Implemented modular `app.dart`, `shared/models/decoded_qr.dart`, `shared/widgets/safety_notice_banner.dart`, `features/home/home_screen.dart`, `features/scanner/scanner_service.dart`, `features/scanner/scanner_screen.dart`, and `features/preview/payload_preview_screen.dart`. `flutter analyze mobile` → `No issues found!`; `cd mobile && flutter test` → `8/8 passed`. `flutter devices` currently shows `macOS` and `Chrome` (iPhone not connected yet).
- 2026-12-19: User noted no USB cable available right now; continued with backend **Block 4**. Added `backend/app/schemas/analysis.py`, `backend/app/services/payload_parser.py`, and `backend/app/tests/test_payload_parser.py`. Verified `backend/.venv/bin/pytest -c backend/pyproject.toml backend/app/tests -v` → `41 passed, 1 warning in 0.21s`.
- 2026-12-19: Connected physical iPhone 15 (`00008120-001A451C02BBA01E`, iOS `27.2.1`), updated bundle ID to `com.vivekghosh.qrshield` (team `G64Z3FWBMK`), built and launched `--release` mode (`29.3s` build, `2.5s` install). User verified both **Camera Scan** and **Gallery Image** paths decoded `upi://pay` QR codes safely without auto-navigation. Marked **Blocks 1–3 complete**.
- 2026-12-19: Completed **Block 5**. Added `ValidatedUrl`/`UrlFeatures` schemas in `backend/app/schemas/analysis.py`, `backend/app/security/url_safety.py`, `backend/app/services/url_features.py`, and `backend/app/tests/test_url_features.py`. Verified `backend/.venv/bin/pytest -c backend/pyproject.toml backend/app/tests -v` → `79 passed, 1 warning in 0.20s`.
- 2026-12-19: Completed **Blocks 6, 8, 9** and wired **Block 10** (`POST /api/v1/analyze`, `AppConfig`, `AnalysisApiClient`, `RiskResultPanel`, `PaymentDetailsCard`, explicit-confirm `url_launcher`). Verified `101/101` backend tests, `12/12` Flutter tests, and deployed connected `--release` build to iPhone 15. Generated 6 fictional demo QR codes + `demo_qr_codes/index.html`.
- 2026-12-22: Completed **Blocks 7, 11, 12, and 13**. Installed `scikit-learn==1.10.0`, `joblib==1.6.0`, `sqflite: ^2.4.8`, `path: ^1.9.1`, `shared_preferences: ^2.5.6`. Built synthetic dataset + `train_model.py` + advisory `MlUrlClassifier` integrated into `RiskEngine` (non-downgradeable reputation invariant tested). Implemented on-device SQLite scan history (`scan_history_repository.dart`, `history_screen.dart`). Added `validate_redirect_target()` SSRF/hop guards, `test_security_and_ml.py`, `evaluate_suite.py`, `backend/Dockerfile`, `.dockerignore`, updated `README.md`, and `docs/SUBMISSION_GUIDE.md`. Verified `130/130` backend tests, `15/15` Flutter tests, `flutter analyze mobile` → `No issues found!`, and restarted FastAPI on `http://0.0.0.0:8000`.
- 2026-12-22: Reconnected **Vivek’s iPhone** (`iPhone 15`, iOS `27.2.1`), rebuilt and deployed latest Block 11 + ML `--release` build (`Runner.app`, 18.2 MB), restarted FastAPI on `0.0.0.0:8000`, verified `9/9` live `POST /api/v1/analyze` calls returned `200 OK`, and saved 6 clean fictional screenshots to `docs/screenshots/` (excluding personal UPI screenshots for privacy). Marked Block 13 screenshots complete in `task.md`.

## Update instructions
After each implementation block, record:
1. Date.
2. Files created or modified.
3. Commands executed.
4. Automated test results.
5. Manual test results.
6. Known limitations/issues.
7. User confirmation.
8. Next block and prerequisites.
