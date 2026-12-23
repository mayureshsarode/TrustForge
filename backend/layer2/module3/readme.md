# Module 3 — Link, QR & Payment Analysis

**PRISM | Layer 2 | QR Fraud, Payment Intent & URL Inspection**

Implements the **LINK, QR & PAYMENT ANALYSIS** component of TrustForge / PRISM-FT02:

1. **QR Code Analysis Module**
   - Accepts PNG, JPEG and WEBP up to 5 MB and 25 megapixels; reports QR codes that are visible but unreadable
   - Image preprocessing (grayscale, CLAHE, multi-scale upscale, Otsu, adaptive binary, inverted polarity)
   - QR decode via `zxing-cpp` plus a complementary `OpenCV QRCodeDetector` pass; finds multiple QR codes
   - Payload classifier (`url`, `payment_intent` for UPI/BharatQR, `phone`/USSD, `sms`, `wifi`, `plain_text`)
   - Claim-vs-payload context check (refund/receive/cashback vs outgoing UPI `pay`/`collect`/`mandate`, amount mismatches in either direction, merchant mismatches). Hindi, Marathi, romanised and mixed messages are translated by RLIM first (see `layer2/rlim/INTEGRATION.md`); a message whose language is not resolved is reported as not assessed
   - UPI/BharatQR structure validation. Payee identity and merchant registration are **not** verified
2. **URL, Redirect & Webpage Analysis**
   - Ingests URLs from raw text, QR payloads, screenshot/video OCR, and explicit URLs
   - Typosquatting and Unicode/IDN homoglyph detection (shared with Module 1 through `layer2/shared/url_intelligence.py`)
   - Webpages are **not opened by default**: this needs `PRISM_ENABLE_LIVE_FETCH=true` and `fetch_webpages=true`. Enable it only with outbound network controls
   - SSRF-guarded bounded redirect chain tracer (blocks private, loopback, link-local, CGNAT, and cloud metadata IPs at every hop)
   - Read-only webpage inspection for credential, OTP/PIN, card, UPI, and KYC prompts (never submits forms or bypasses logins/CAPTCHAs)
   - Bounded-timeout WHOIS + RDAP domain age lookup with graceful degradation

## Scores

`qr_risk_score` (the QR itself), `url_risk_score` (its links) and `qr_mismatch_score` (contradiction with the
message) are separate. `null` means not assessed, never zero risk. See `IMPLEMENTATION_LOG.md` for details.

## API Endpoints

Mounted inside `backend/layer2/main.py`:

- `POST /analyze/qr` — Multipart image upload + optional `context_text`
- `POST /analyze/url` — JSON payload with `url`, `urls`, or `text`
- `POST /analyze/link-qr` — Unified endpoint consumed by Layer 3 `/brain/orchestrate`

## Running Offline Tests

```bash
cd backend
python -m pytest layer2/module3 layer3/tests -q
```
