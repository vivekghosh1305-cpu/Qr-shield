# QRShield — Product Requirements Document

## 1. Product summary
**Name:** QRShield  
**Type:** Android QR-code safety scanner with a Python URL-analysis API  
**Domain:** Cybersecurity, computer vision, and mobile applications

QRShield lets a user scan a QR code with the camera or import a QR image, decode its contents without opening them, identify the payload type, inspect supported web destinations and payment-request details, and explain potential risks before the user chooses what to do.

## 2. Problem
QR codes conceal their payload until decoded. A malicious or replaced code may lead to phishing, malware-distribution pages, or unexpected payment requests. Users may act without checking the destination.

## 3. Goals
- Decode QR payloads from camera scans and imported images.
- Identify supported payload types: web URL, payment URI, contact card, Wi-Fi configuration, and plain text.
- Display the decoded destination before opening another app or browser.
- Assess URLs using static features and available reputation signals.
- Parse supported payment URIs and display payee identifier and amount exactly as encoded.
- Provide understandable risk reasons and let users make a manual decision.
- Optionally keep scan history locally, with privacy-conscious retention.

## 4. Non-goals
- Guaranteeing that a URL or payment recipient is safe.
- Proving the real-world identity of a payment recipient from a VPA alone.
- Automatically opening URLs or initiating payments.
- Downloading or executing files from scanned destinations.
- Claiming to invent QR security or replace browser security products.
- Building user accounts or cloud scan-history sync in the MVP.

## 5. Intended users
Consumers, students, retail customers, event visitors, and small-business staff who scan QR codes.

## 6. User journeys
### Journey A — Web URL
1. User opens QRShield.
2. User scans a QR code or imports an image.
3. QRShield decodes the payload without navigating to it.
4. The app identifies it as a web URL and displays the destination.
5. The backend evaluates static URL features and configured reputation sources.
6. The app displays a risk level, evidence/reasons, and a cautionary explanation.
7. User can copy, cancel, or explicitly choose to open the URL after confirmation.

### Journey B — Payment URI
1. User scans/imports a supported payment QR.
2. QRShield parses the payment URI.
3. The app displays the payee identifier and amount as encoded.
4. The app clearly states that parsing does not verify the recipient's identity.
5. User can cancel or continue outside QRShield after explicit confirmation.

### Journey C — Other payloads
The app identifies contact-card, Wi-Fi, or plain-text payloads and displays their contents safely. It does not silently join a network, add a contact, or execute an action.

## 7. Functional requirements
| ID | Requirement | Priority |
|---|---|---|
| FR-01 | Scan QR codes using the device camera | Must |
| FR-02 | Import an image and decode its QR code | Must |
| FR-03 | Display raw decoded payload without opening it | Must |
| FR-04 | Identify payload type and supported URI scheme | Must |
| FR-05 | Validate web URL structure and allowed schemes | Must |
| FR-06 | Extract explainable URL features | Must |
| FR-07 | Show reputation lookup results when providers are configured | Should |
| FR-08 | Produce a risk category and reasons | Must |
| FR-09 | Parse supported payment URIs and preview payee/amount | Should |
| FR-10 | Store scan history locally with clear retention controls | Should |
| FR-11 | Let the user copy, cancel, or explicitly confirm navigation | Must |
| FR-12 | Handle malformed and unsupported payloads gracefully | Must |

## 8. Non-functional requirements
- Security: never auto-open payloads; protect URL analysis against SSRF.
- Privacy: minimize data sent to backend and avoid unnecessary retention.
- Reliability: handle malformed images, invalid payloads, timeouts, and provider outages.
- Usability: plain-language warnings with reasons, not just a numeric score.
- Maintainability: separate modules and documented API contracts.
- Performance: measure scan-to-decision time; establish a target after baseline testing.
- Accessibility: readable contrast, scalable text, and clear control labels.

## 9. Risk presentation
Use three user-facing categories:
- **Dangerous:** confirmed malicious reputation or a high-confidence dangerous rule.
- **Suspicious:** concerning features, unknown reputation, or inconclusive signals.
- **No known threat detected:** no threat found in available checks. This is not a guarantee of safety.

A numeric score, if shown, must be described as an estimate and accompanied by reasons. ML must never downgrade a confirmed malicious reputation result.

## 10. MVP scope
- Camera/gallery QR scanner.
- Payload decoding and type detection.
- Destination preview.
- URL syntax/static-feature checks.
- Reputation integration with PhishTank and/or URLhaus where access and terms permit.
- Clear risk warning and explicit user decision.
- Basic test suite and demonstration samples.

Payment URI preview is a planned second milestone if not completed in the initial MVP.

## 11. Success measures
- QR decode success rate across lighting, angle, and image quality.
- Precision and recall for malicious URL classification.
- False-positive rate on legitimate but unfamiliar domains.
- Correct parsing rate for supported payment URIs.
- Time from scan to decision.
- SSRF and unsafe-navigation test results.

No performance result should be claimed until measured on a held-out dataset or controlled test set.

## 12. Constraints and assumptions
- Primary client is Android using Flutter.
- Backend uses Python and FastAPI.
- QR decoding may use Google ML Kit or ZXing.
- Initial ML candidate is Logistic Regression; it complements rules and reputation.
- SQLite is the default local store. PostgreSQL is unnecessary unless accounts or shared server-side data are introduced.
- Provider APIs, keys, quotas, licensing, and terms must be checked at implementation time.

## 13. Acceptance criteria
The MVP is accepted when a user can scan/import a QR image, see its decoded payload and type, receive a reasoned URL assessment for web links, preview supported payment fields without identity claims, and choose what to do without automatic navigation. Automated tests must cover malformed payloads and unsafe URL targets.
