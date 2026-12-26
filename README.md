# QRShield

QR-code destination and payment-request safety scanner built with a **Flutter** mobile client (iOS-first on macOS, cross-platform for Android) and a **Python + FastAPI** backend.

## Current Status
- **Block 1 (partial):** FastAPI backend skeleton, virtual environment, tests, `.gitignore`, and `.env.example` are set up and passing locally.
- **Pending local tools for mobile (`mobile/`):** Full **Xcode**, **CocoaPods**, and **Flutter SDK** are not yet installed on this machine.

## Repository Structure
```text
.
├── .gitignore
├── README.md
├── 02_QRShield_Project_Guide.pdf
├── agent.md / architecture.md / build_plan.md / prd.md / progress.md / project.md / task.md
└── backend/
    ├── .env.example
    ├── pyproject.toml
    ├── requirements.txt
    └── app/
        ├── main.py
        ├── api/routes/health.py
        ├── core/config.py
        ├── schemas/
        ├── services/
        │   └── reputation/
        ├── security/
        └── tests/test_health.py
```

## Backend Setup & Run (from `backend/`)

```bash
# 1. Create virtual environment (already created in backend/.venv)
python3 -m venv .venv

# 2. Install pinned dependencies
.venv/bin/pip install -r requirements.txt

# 3. Optional: copy environment template
cp .env.example .env

# 4. Run smoke tests
.venv/bin/pytest -v

# 5. Start the API locally
.venv/bin/uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

When running, visit:
- `http://127.0.0.1:8000/` — API metadata
- `http://127.0.0.1:8000/health` — Health check
- `http://127.0.0.1:8000/docs` — Interactive OpenAPI docs

> For testing from a physical **iPhone** on the same Wi-Fi later, run Uvicorn with `--host 0.0.0.0 --port 8000` and connect to `http://<mac-local-ip>:8000`.

## Next Mobile Setup Steps (Mac + iPhone)
1. Install **Xcode** from the Mac App Store, then run:
   ```bash
   sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer
   sudo xcodebuild -runFirstLaunch
   ```
2. Install **CocoaPods** and **Flutter SDK** (for example via Homebrew):
   ```bash
   brew install cocoapods
   brew install --cask flutter
   ```
3. Run `flutter doctor` and fix any reported iOS items.
4. Once `flutter doctor` is ready, initialize `mobile/` with `flutter create mobile` and confirm Block 1 is complete.

*(If your college requires an Android `.apk`, Android Studio + Android SDK can be added later without changing the Flutter codebase.)*
