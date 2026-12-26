# QRShield — Agent Instructions

## Mission
Build QRShield, a QR-code destination and payment-request safety scanner, as a Flutter Android application backed by a Python FastAPI service. Follow the approved project guide and the documents in this folder.

## Working rules
1. Implement the project one block at a time, following `build_plan.md`.
2. Keep each feature in a separate module/file. Avoid putting unrelated logic in one large file.
3. Before starting a new block, inspect the existing code and `progress.md`.
4. Do not mark a block complete until it runs and its acceptance tests pass.
5. After each block, update `progress.md` and `task.md` with what changed, test results, known issues, and the next step.
6. Prefer small, readable functions, type hints, clear names, and comments explaining non-obvious security decisions.
7. Keep secrets and API keys out of source control. Use environment variables and a local `.env` file excluded by `.gitignore`.
8. Pin tested dependency versions in the final dependency files. Do not claim compatibility without testing it.
9. Do not invent test results, model accuracy, dataset size, or external-service availability.
10. If a requirement is ambiguous or unsafe, stop and document the issue rather than silently guessing.

## Security requirements
- Never automatically open a decoded URL.
- Show the decoded payload and content type before any user action.
- Treat all QR payloads and remote reputation responses as untrusted input.
- Validate URL schemes and hostnames before analysis.
- For any server-side URL retrieval, block loopback, private, link-local, multicast, reserved, and cloud-metadata destinations; validate resolved IP addresses and re-check redirects.
- Limit redirect count, response size, connection/read timeouts, and allowed content types. Do not download or execute files.
- Do not let a URL-analysis endpoint become an unrestricted proxy. Prefer reputation APIs and static URL features over fetching arbitrary pages.
- Do not expose secrets in logs or API responses.
- Display UPI/payee identifiers and amounts exactly as parsed. Never claim that a VPA belongs to a named person unless verified through an authorised trusted source.
- A model score is advisory. A known-malicious reputation result must not be overridden by an ML model.
- Do not label a URL “safe” merely because no threat was found. Prefer “No known threat detected” with a caveat.

## Architecture boundaries
- Flutter owns camera/gallery interaction, preview, user confirmation, and local scan history.
- FastAPI owns payload parsing, URL feature extraction, risk assessment, and reputation-service adapters.
- Keep QR decoding, URI parsing, URL features, reputation lookups, risk scoring, and persistence as separate modules.
- Keep API request/response schemas explicit and versionable.
- Keep the first milestone runnable without API keys by supporting deterministic local rules and clearly reporting unavailable reputation providers.

## Definition of done for every block
- Code is in the intended module.
- Dependencies and setup instructions are updated if needed.
- Positive, negative, and malformed-input tests are included where relevant.
- The feature has been run locally or on an emulator/device.
- Errors and limitations are recorded.
- `progress.md` and `task.md` reflect the actual state.

## Required collaboration style
Explain commands with the directory from which they should be run. Provide expected output and troubleshooting notes. Do not proceed to the next block until the user confirms the current block passes, unless the user explicitly asks to continue.
