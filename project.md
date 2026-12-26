# QRShield — Project Overview

## Project identity
- **Project title:** QRShield
- **Subtitle:** QR-code destination and payment-request safety scanner
- **Domain:** Cybersecurity, computer vision, mobile application development
- **Client:** Flutter Android application
- **Backend:** Python + FastAPI
- **Difficulty in guide:** Easy–Medium

## One-sentence description
Scan or import a QR image, decode its contents, inspect the destination safely, and explain risks before the user opens a link or confirms a payment.

## Problem statement
A QR code conceals its content until decoded. A sticker placed over a genuine code or a QR code in a message may lead to a phishing page, malware-distribution site, or unexpected payment request. Users often do not inspect the destination before acting.

## Objectives
1. Decode QR content and classify its type.
2. Show decoded destination before launching another app or browser.
3. Assess URLs with domain, redirect, and reputation signals.
4. Parse supported payment URIs and display recipient/amount details for review.
5. Provide understandable reasons and a safe manual decision.

## Main modules
1. Camera/gallery QR reader.
2. Payload decoder and URI parser.
3. URL feature extractor and reputation connector.
4. Redirect analysis in an isolated service, only if safely required.
5. UPI/payment URI preview.
6. Risk scoring and evidence panel.
7. Scan history with local-only retention option.

## Recommended stack
| Layer | Technology |
|---|---|
| Mobile | Flutter + camera/scanner plugin |
| QR decoding | Google ML Kit Barcode Scanning or ZXing |
| Backend | Python + FastAPI |
| ML | Logistic Regression initially; XGBoost optional later |
| Storage | SQLite locally |
| Deployment | Docker + small cloud instance, after local validation |

## Proposed final demonstration
Demonstrate three controlled samples:
1. A safe sample QR code.
2. A fictional phishing URL QR code using a non-live reserved/example domain.
3. A payment URI with fictional values.

Show how decoded content differs and why QRShield asks for caution before opening or paying. Do not browse or activate malicious URLs.

## Expected submission
- Working source code and setup instructions.
- System architecture, database design, and API documentation.
- Dataset description, licensing/terms, preprocessing, and split details where applicable.
- Test cases, measured evaluation results, error analysis, and screenshots.
- Security, privacy, limitations, and future-work sections.
- Short demonstration video or reproducible demonstration script.

## Scope note
QRShield combines existing QR decoding, URL analysis, and reputation services into an explainable workflow. It should not claim to invent QR security. External feeds and API terms must be re-checked before use.
