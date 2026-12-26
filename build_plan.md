# QRShield — Build Plan

## Delivery method
Implement one block at a time. Test and obtain user confirmation before moving to the next block. Keep modules independently editable. The plan follows the QRShield project guide.

## Proposed repository layout

```text
QRShield/
├── agent.md
├── prd.md
├── build_plan.md
├── task.md
├── project.md
├── architecture.md
├── progress.md
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── api/
│   │   ├── core/
│   │   ├── schemas/
│   │   ├── services/
│   │   ├── security/
│   │   └── tests/
│   ├── requirements.txt
│   └── .env.example
└── mobile/
    └── (Flutter application)
```

## Implementation blocks

| Block | Scope | Deliverable | Exit test |
|---|---|---|---|
| 1 | Environment and repository setup | Flutter app, FastAPI skeleton, dependency files | Flutter doctor and API health endpoint pass |
| 2 | Flutter scanner UI | Camera permission, live scan, gallery import | Camera and image QR scan work on emulator/device |
| 3 | QR decoding | Decoder integration and raw payload screen | Valid, invalid, and no-QR image cases handled |
| 4 | Payload classification | URL, payment URI, vCard, Wi-Fi, plain text identification | Fixture-based parser tests pass |
| 5 | URL validation/features | Scheme/host validation and feature extractor | Valid/invalid URL and feature tests pass |
| 6 | Reputation adapters | PhishTank/URLhaus connectors, caching, timeouts, rate limits | Mocked provider tests and unavailable-provider path pass |
| 7 | ML model | Dataset preparation, split strategy, Logistic Regression pipeline | Reproducible training and held-out evaluation |
| 8 | Risk engine | Combine reputation, rules, and ML with explanations | Known-malicious result cannot be downgraded |
| 9 | Payment preview | Parse supported payment URI fields | Exact encoded payee/amount displayed; no identity claim |
| 10 | Flutter/API integration | Typed API client, loading/error states | End-to-end scan-to-analysis flow works |
| 11 | Local history | SQLite storage and retention/delete controls | Save, list, and delete history tests pass |
| 12 | Security and evaluation | Malformed payload, SSRF, redirect, false-positive tests | Security test suite passes; metrics documented |
| 13 | Finalization | UI polish, report assets, setup guide, demo script | Reproducible demo and submission checklist complete |

## Block-by-block working protocol
For each block:
1. Read `progress.md` and `task.md`.
2. Confirm prerequisites from earlier blocks.
3. Implement only the current block.
4. Add/update tests.
5. Run formatter, static checks, and tests.
6. Manually test on emulator/device or local API as applicable.
7. Record exact commands and actual results.
8. Update progress and tasks.
9. Stop and ask the user to confirm before proceeding.

## Suggested technology choices
- Mobile: Flutter and a maintained camera/QR scanning plugin.
- QR decoding: Google ML Kit Barcode Scanning or ZXing.
- Backend: Python + FastAPI + Uvicorn.
- ML: scikit-learn Logistic Regression initially.
- Storage: SQLite locally.
- Deployment: Docker only after local development and tests are stable.

## Dataset workflow
- Use verified malicious URLs from documented sources such as PhishTank and URLhaus, subject to current access terms.
- Use a documented, dated benign-domain source such as Tranco; a benign domain list does not guarantee every URL path is safe.
- De-duplicate records.
- Split by registrable domain and time to reduce data leakage.
- Keep a separately labelled QR test set with URL, payment-like URI, text, and contact-card payloads.
- Never browse active malicious URLs as student test targets. Use offline fixtures and mock reputation responses.

## Security gates
- Never auto-open scanned URLs.
- Never create an unrestricted URL-fetch proxy.
- If server-side retrieval is introduced, block loopback, private, link-local, multicast, reserved, and metadata IP ranges; validate DNS results and every redirect target.
- Limit redirects, response sizes, content types, and timeouts.
- Do not download or execute remote content.
- Reputation result and ML result must remain distinguishable in the evidence panel.
