# START HERE: PRISM Module 3 (Link, QR & Payment Analysis) Setup, Run & Test Guide

This guide documents everything added and modified for **Module 3 (Link, QR & Payment Analysis)** inside PRISM, along with exact instructions to boot all four services locally, run the automated 18 check verification suite, and demonstrate every detection path in the browser.

## 1. What We Built and Changed

### Module 3: Independent QR, Payment & Upgraded URL Analyzer (`backend/layer2/module3/`)
Module 3 implements both **independent QR analysis** and **QR to URL forwarding** inside a self contained pipeline that does not depend on Module 2 (Image/Media Deepfake Analysis):

* **`qr_decoder.py`**: Native QR decoding via `zxing-cpp` with automatic OpenCV fallback and optional screenshot OCR hook (`pytesseract`).
* **`payload_classifier.py`**: Classifies decoded QR payloads into UPI payment URIs (`upi://pay`), BharatQR / EMVCo strings, USSD call forwarding codes, web URLs, and plain text.
* **`context_checker.py`**: Cross checks decoded payment intents against accompanying claim text (for example, catching scams promising a refund/reward while encoding an outgoing UPI debit request) and flags unverified personal VPAs or mismatched amounts.
* **`url_analyzer.py` + `ssrf_guard.py` + `webpage_inspector.py`**: Upgraded URL, Redirect & Webpage Analysis engine shared by both standalone `POST /analyze/url` requests and URLs extracted from QR codes. Closes earlier Module 1 blind spots:
  * **IDN Homoglyph & Punycode detection**: Catches both raw Unicode lookalikes (e.g., Cyrillic `sеbi.gov.in`) and wire format Punycode (`xn--sbi-rdd.gov.in`).
  * **Typosquat & brand spoof detection**: Compares candidate domains against deduplicated registrable trusted Indian banking, brokerage, civic, and regulatory domains (`sebi.gov.in`, `rbi.org.in`, etc.) without false positives on unrelated subdomains like `drive.google.com` or `docs.google.com`.
  * **Hosted phishing platform detection**: Flags abused legitimate form/doc hosts such as `docs.google.com/forms/...` (`is_hosted_phishing_platform: true`).
  * **SSRF protection**: Blocks private networks, localhost, and cloud metadata IPs (`169.254.169.254`) before any socket opens, including mid redirect hops.
  * **Safe bounded inspection**: Enforces strict hop and response size limits, never auto opens URLs or initiates payments, never submits forms, and flags CAPTCHA/login gates without bypassing them.
* **`router.py`, `pipeline.py`, `schemas.py`**: Exposes `POST /analyze/qr`, `POST /analyze/url`, and `POST /analyze/link-qr`, stamping every response with `safeguards_applied`.
* **`tests/test_module3.py`**: 12 deterministic offline unit tests covering UPI refund scams, BharatQR amount mismatches, USSD blocking, quishing QR end to end, Cyrillic/Punycode homoglyphs, hosted phishing forms, SSRF blocking, mid chain localhost redirects, CAPTCHA flagging, inverted QR decoding, and legitimate domain false positive checks.

### Backend, Database & Frontend Integration Changes
* **`backend/layer2/main.py`**: Added a graceful `ModuleNotFoundError` fallback around Module 2 (`media_router`) so Layer 2 boots cleanly with Module 1 and Module 3 active even when heavy audio/video dependencies (such as `librosa`) are not installed locally.
* **`backend/layer3/db.py`**: Added automatic SQLite compatibility (`connect_args={"check_same_thread": False}`) for local development while keeping PostgreSQL connection pooling (`pool_size=5`, `max_overflow=10`) untouched for production.
* **`backend/layer3/` (Central Brain & Persistence)**: Integrated `url_risk_score`, `qr_mismatch_score`, and `link_qr_evidence` into the Random Forest scoring pipeline (`rf_model.joblib`) and `scan_history` database table.
* **`frontend/src/App.tsx`**: Added a **development only** login bypass (`import.meta.env.DEV && import.meta.env.VITE_BYPASS_AUTH === 'true'`) so `/dashboard` opens directly during local Vite testing while production builds (`npm run build`) stay protected by Google OAuth.
* **`frontend/src/pages/Dashboard.tsx`**: Renders the **URL Risk Score**, **QR Mismatch Score**, 5 axis radar chart, and **Link, QR & Payment Evidence** panel.
* **`prism_qr_samples/`**: Consolidated demo QR code PNGs right inside the repository root (`test_upi_refund_scam.png` and `test_quishing_url.png`). No backend or frontend code hardcodes any disk path.
* **`verify_prism.sh`**: Executable one shot verification script at the repo root that runs 18 automated checks across files, syntax, SQLite boot, `pytest`, live service health, URL analysis, and QR analysis.

---

## 2. One Time Local Environment Setup

Skip this section if `backend/.env` and `frontend/.env.local` already exist on your machine.

### A. Create `backend/.env` (Local SQLite Mode)
Run from the `PRISM-main` root directory:

```bash
cd backend
JWT_VAL=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
cat << ENVEOF > .env
DATABASE_URL=sqlite:///${PWD}/prism_local.db
LAYER1_URL=http://127.0.0.1:8000
LAYER2_URL=http://127.0.0.1:8001
JWT_SECRET=${JWT_VAL}
GOOGLE_CLIENT_ID=local-dev-placeholder
GROQ_API_KEY=
RESEND_API_KEY=
RESEND_FROM_EMAIL=
ENVEOF
cd ..
```

Notes:
* `GOOGLE_CLIENT_ID` must be non empty because `layer3/auth_router.py` checks it on startup. `local-dev-placeholder` works for guest scans; swap in your real OAuth Client ID when testing Google Sign In.
* `GROQ_API_KEY` is optional locally. When left blank, Layer 3 cleanly returns an unavailable notice in the LLM summary box while every score, gauge, and evidence panel renders normally.
* Using `127.0.0.1` prevents macOS IPv6 `localhost` resolution mismatches between layers.

### B. Create `frontend/.env.local` (Local Dev Auth Bypass)
Run from the `PRISM-main` root directory:

```bash
cat << ENVEOF > frontend/.env.local
VITE_GOOGLE_CLIENT_ID=local-dev-placeholder
VITE_BYPASS_AUTH=true
ENVEOF
```

Leave `VITE_API_URL` unset for local multi port development so `frontend/src/api.ts` targets `localhost:8000`, `localhost:8001`, and `localhost:8002` directly.

---

## 3. How to Open the 4 Terminal Tabs and Start PRISM

Open **4 separate Terminal tabs** (`Command + T` on macOS). From inside your `PRISM-main` folder, run one service per tab:

### Tab 1: Layer 1 (Auth & Content Fingerprinting on Port `8000`)
```bash
cd /Users/dk9595c/Desktop/PRISM-main/backend && python -m uvicorn layer1.app.main:app --host 127.0.0.1 --port 8000 --reload --env-file .env
```

### Tab 2: Layer 2 (AI Engine + Module 3 Link/QR Analyzer on Port `8001`)
```bash
cd /Users/dk9595c/Desktop/PRISM-main/backend && python -m uvicorn layer2.main:app --host 127.0.0.1 --port 8001 --reload
```
*(Expect a harmless warning if Module 2 is skipped due to missing `librosa`, followed by `Application startup complete.`)*

### Tab 3: Layer 3 (Central Brain & Orchestrator on Port `8002`)
```bash
cd /Users/dk9595c/Desktop/PRISM-main/backend && python -m uvicorn layer3.main:app --host 127.0.0.1 --port 8002 --reload --env-file .env
```
*(On first boot, SQLAlchemy automatically creates the `users` and `scan_history` tables in `backend/prism_local.db` and loads `rf_model.joblib`.)*

### Tab 4: React Frontend (Vite Dev Server on Port `5173`)
```bash
cd /Users/dk9595c/Desktop/PRISM-main/frontend && npm run dev
```

*(Teammates on another machine: replace `/Users/dk9595c/Desktop/PRISM-main` with your local clone path.)*

---

## 4. How to Run All Automated Tests

### Option 1: Run the Full 18 Check Verification Suite (Recommended)
With all 4 tabs running, open a 5th tab (or any free terminal) inside `PRISM-main` and run:

```bash
./verify_prism.sh
```

What `./verify_prism.sh` verifies in one shot:
1. **Repo & config checks (3)**: QR PNGs exist in `prism_qr_samples/`, zero hardcoded Desktop paths remain in code/docs, and local `.env` / dev bypass files are present.
2. **Syntax & DB boot checks (2)**: Compiles `layer2/main.py`, `layer2/module3/url_analyzer.py`, and `layer3/db.py`; imports `layer3.main` against the configured database and Random Forest model.
3. **Unit test suite (1)**: Runs all **12 `pytest` tests** in `backend/layer2/module3/tests/test_module3.py`.
4. **Live health checks (4)**: Confirms `200 OK` on ports `8000`, `8001`, `8002`, and `5173`.
5. **Live URL Analyzer checks (6)**: Raw Unicode Cyrillic homoglyph (`1.0`), Punycode IDN homoglyph (`1.0`), SSRF metadata IP block (`0.85`, `blocked_ssrf`), Google Forms hosted phishing (`0.7`, `is_typosquat: false`), benign Google Drive (`0.0`), and official `scores.sebi.gov.in` (`0.0`).
6. **Live QR Analyzer checks (2)**: UPI refund vs pay scam (`zxing-cpp`, `sebi.refunddesk@okaxis`, `5000.0`, `qr_mismatch_score: 0.92`) and Quishing QR forwarded to URL Analyzer (`url_risk_score: 1.0`, `qr_mismatch_score: 0.9`, `target_spoofed: sebi.gov.in`).

Look for **`VERIFICATION COMPLETE | PASSED: 18 | FAILED: 0`** at the bottom.

### Option 2: Run Offline Unit Tests Only (No Servers Required)
```bash
cd backend && pytest layer2/module3/tests/test_module3.py -v
```

### Option 3: Optional Live Network Redirect & Domain Age Check
The verification script keeps `fetch_webpages: false` and `lookup_domain_age: false` so offline tests stay deterministic. To test a live public HTTP redirect chain and RDAP/WHOIS lookup over WiFi:

```bash
curl -s -X POST http://127.0.0.1:8001/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "http://sebi.gov.in", "fetch_webpages": true, "lookup_domain_age": true}' | python3 -m json.tool
```

---

## 5. How to Test in the Browser (Live Demo Walkthrough)

### A. Full PRISM Dashboard (`http://localhost:5173/dashboard`)
Open `http://localhost:5173/dashboard` in your browser and run these three scenarios:

| Demo Scenario | File Upload (`prism_qr_samples/`) | Claim Text Input | Expected Result |
| :--- | :--- | :--- | :--- |
| **1. Combined UPI Refund Scam** | `test_upi_refund_scam.png` | `Scan this SEBI QR code and enter UPI PIN to receive your Rs 5000 refund` | Critical Malicious verdict, **92% QR Mismatch**, VPA `sebi.refunddesk@okaxis`, `INR 5000`, outgoing debit contradiction warning |
| **2. Quishing QR to URL Forwarding** | `test_quishing_url.png` | *(Leave empty)* | **100% URL Risk**, **90% QR Mismatch**, decodes `https://sebii.gov.in/kyc-verify` and flags `sebi.gov.in` as spoofed target |
| **3. Text Only Homoglyph Link** | *(No file)* | `Urgent SEBI KYC update at https://xn--sbi-rdd.gov.in/kyc` | **100% URL Risk**, IDN Punycode homoglyph alert targeting `sebi.gov.in` |

### B. Direct Module 3 Swagger UI (`http://127.0.0.1:8001/docs`)
Use Swagger whenever you want to show judges the raw JSON payloads and `safeguards_applied` audit trail directly:
* **`POST /analyze/qr`**: Upload `prism_qr_samples/test_quishing_url.png` (or `test_upi_refund_scam.png`), set `fetch_webpages` and `lookup_domain_age` to `false`, and click **Execute** to inspect `qr_analysis`, `decoder_engine: "zxing-cpp"`, and forwarded `url_analyses`.
* **`POST /analyze/url`**: Test `{"url": "http://169.254.169.254/latest/meta-data/", "fetch_webpages": true, "lookup_domain_age": false}` to demonstrate live SSRF blocking (`fetch_status: "blocked_ssrf"`).

---

## 6. Key API Endpoints (Module 3 on Port `8001`)

* `POST /analyze/qr`: Accepts multipart `file` (QR image) + optional `context_text`, `fetch_webpages`, and `lookup_domain_age`. Decodes QR, evaluates payment/intent mismatch, and automatically forwards extracted URLs to `url_analyzer.py`.
* `POST /analyze/url`: Accepts JSON `{"url": "...", "fetch_webpages": true/false, "lookup_domain_age": true/false}` for standalone URL, homoglyph, SSRF, redirect, and webpage prompt inspection.
* `POST /analyze/link-qr`: Unified endpoint accepting combined text, URLs, and optional QR upload for Layer 3 orchestration.
* `GET /health`: Health check across Layer 1 (`8000`), Layer 2 (`8001`), and Layer 3 (`8002`).

---

## 7. Notes & Pre Deployment Checklist

* **OCR on macOS vs Cloud**: QR decoding works out of the box via `zxing-cpp` and OpenCV. Screenshot text OCR (`pytesseract`) requires the system `tesseract` binary locally (otherwise `ocr_text` safely degrades to `""` and relies on `context_text`). On Hugging Face Spaces, `packages.txt` already installs `tesseract-ocr`.
* **Do not commit local dev artifacts**: Keep `backend/.env`, `backend/prism_local.db`, `frontend/.env.local`, and temporary `.bak` files (`backend/layer2/main.py.bak`, `backend/layer2/module3/url_analyzer.py.bak`, `backend/layer3/db.py.bak`, `frontend/src/App.tsx.bak`) out of Git commits and deployment archives.
* **Production database & ML versions**: `layer3/db.py` automatically uses PostgreSQL pooling whenever `DATABASE_URL` starts with `postgresql`. Keep `scikit-learn` versions aligned between local training and your deployed server when shipping `rf_model.joblib`.
