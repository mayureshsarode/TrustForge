#!/usr/bin/env bash
# ==============================================================================
# PRISM End to End Verification Suite
# Verifies Module 3 (URL, Redirect, QR & UPI), SQLite setup, all 3 backend
# layers, the React frontend, and portable QR sample assets in one run.
#
# Usage:
#   ./verify_prism.sh
# ==============================================================================

# Resolve the repository root dynamically so this script works from any directory
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT" || exit 1

PASS=0
FAIL=0

# Helper 1: Run a shell command and record PASS or FAIL
check_cmd() {
  local label="$1"
  shift
  if "$@"; then
    echo "[PASS] $label"
    PASS=$((PASS + 1))
  else
    echo "[FAIL] $label"
    FAIL=$((FAIL + 1))
  fi
}

# Helper 2: Validate a JSON HTTP response against a Python assertion expression
check_json() {
  local label="$1"
  local expr="$2"
  local payload="$3"
  if printf '%s' "$payload" | python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
except Exception as e:
    print(f'  -> Invalid/empty JSON response: {e}')
    sys.exit(1)

def find(o, k):
    if isinstance(o, dict):
        if k in o:
            return o[k]
        for v in o.values():
            r = find(v, k)
            if r is not None:
                return r
    elif isinstance(o, list):
        for x in o:
            r = find(x, k)
            if r is not None:
                return r
    return None

try:
    assert ($expr)
except AssertionError:
    print(f'  -> Assertion failed. Got: {json.dumps(d)[:300]}')
    sys.exit(1)
"; then
    echo "[PASS] $label"
    PASS=$((PASS + 1))
  else
    echo "[FAIL] $label"
    FAIL=$((FAIL + 1))
  fi
}

echo ""
echo "Running PRISM verification from: $REPO_ROOT"
echo ""
echo "--- 1. Folder Structure, Assets & Local Dev Config ---"

# Confirm demo QR PNGs live inside PRISM-main/prism_qr_samples/
check_cmd "QR sample PNGs exist inside PRISM-main/prism_qr_samples/" \
  bash -c 'test -f ./prism_qr_samples/test_upi_refund_scam.png && test -f ./prism_qr_samples/test_quishing_url.png'

# Confirm zero hardcoded Desktop paths remain in source code or docs
check_cmd "No hardcoded prism_qr_samples paths in backend, frontend, or docs" \
  bash -c 'test -z "$(grep -rn --exclude-dir=__pycache__ --exclude-dir=.pytest_cache --exclude-dir=node_modules --exclude-dir=dist "prism_qr_samples" backend/ frontend/src/ *.md 2>/dev/null)"'

# Confirm local SQLite backend/.env and frontend dev auth bypass exist
check_cmd "backend/.env and frontend/.env.local dev bypass configured" \
  bash -c 'test -f backend/.env && grep -q "VITE_BYPASS_AUTH=true" frontend/.env.local && grep -q "VITE_BYPASS_AUTH" frontend/src/App.tsx'

echo ""
echo "--- 2. Python Syntax, Database & Layer 3 Boot Check ---"

# Compile every backend Python file modified during Module 3 integration
check_cmd "Syntax compile: layer2/main.py, url_analyzer.py, layer3/db.py" \
  bash -c 'cd backend && python3 -m py_compile layer2/main.py layer2/module3/url_analyzer.py layer3/db.py'

# Verify Layer 3 connects cleanly (SQLite or PostgreSQL) and loads CentralBrain
check_cmd "Layer 3 imports cleanly with database engine and CentralBrain model" \
  bash -c 'cd backend && python3 -c "import layer3.db, layer3.main; assert str(layer3.db.engine.url).startswith((\"sqlite\", \"postgresql\"))"'

echo ""
echo "--- 3. Module 3 Unit Tests (12/12 pytest) ---"

# Run the full offline unit test suite for QR, UPI, BharatQR, USSD, IDN, SSRF, and redirects
check_cmd "Module 3 pytest suite (12 unit tests)" \
  bash -c 'cd backend && pytest layer2/module3/tests/test_module3.py -v'

echo ""
echo "--- 4. Live Service Health Checks (Ports 8000, 8001, 8002, 5173) ---"

# Verify Layer 1 (Auth), Layer 2 (AI + Module 3), Layer 3 (Central Brain), and Vite UI
check_json "Layer 1 health (port 8000)" 'd.get("status") == "ok" and d.get("layer") == 1' \
  "$(curl -s http://127.0.0.1:8000/health)"

check_json "Layer 2 health (port 8001)" 'd.get("status") == "ok" and d.get("layer") == 2' \
  "$(curl -s http://127.0.0.1:8001/health)"

check_json "Layer 3 health (port 8002)" 'd.get("status") == "ok" and d.get("layer") == 3' \
  "$(curl -s http://127.0.0.1:8002/health)"

check_cmd "React frontend reachable (port 5173)" \
  curl -sf http://localhost:5173 -o /dev/null

echo ""
echo "--- 5. Live URL Analyzer Tests (POST /analyze/url on port 8001) ---"

# Test A1: Raw Unicode Cyrillic homoglyph (sеbi.gov.in) + clean non-ASCII message fix
RESP=$(curl -s -X POST http://127.0.0.1:8001/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "https://s\u0435bi.gov.in/kyc", "fetch_webpages": false, "lookup_domain_age": false}')
check_json "Unicode Cyrillic homoglyph (score=1.0, clean Non-ASCII warning)" \
  'd["url_risk_score"] == 1.0 and d["url_analyses"][0]["is_homoglyph"] is True and d["url_analyses"][0]["is_punycode"] is False and d["url_analyses"][0]["target_spoofed"] == "sebi.gov.in" and any("Non-ASCII internationalized domain detected" in r for r in d["url_analyses"][0]["risk_reasons"])' \
  "$RESP"

# Test A2: Wire format Punycode homoglyph (xn--sbi-rdd.gov.in)
RESP=$(curl -s -X POST http://127.0.0.1:8001/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "https://xn--sbi-rdd.gov.in/kyc", "fetch_webpages": false, "lookup_domain_age": false}')
check_json "Punycode IDN homoglyph (is_punycode=true, score=1.0)" \
  'd["url_risk_score"] == 1.0 and d["url_analyses"][0]["is_homoglyph"] is True and d["url_analyses"][0]["is_punycode"] is True and d["url_analyses"][0]["target_spoofed"] == "sebi.gov.in"' \
  "$RESP"

# Test B: SSRF guard blocks AWS/cloud metadata IP before opening any socket
RESP=$(curl -s -X POST http://127.0.0.1:8001/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "http://169.254.169.254/latest/meta-data/", "fetch_webpages": true, "lookup_domain_age": false}')
check_json "SSRF metadata IP block (fetch_status=blocked_ssrf, score=0.85)" \
  'd["url_risk_score"] == 0.85 and d["url_analyses"][0]["fetch_status"] == "blocked_ssrf"' \
  "$RESP"

# Test C: Hosted phishing form (verifies pay.google.com false positive fix -> score=0.7, not 1.0)
RESP=$(curl -s -X POST http://127.0.0.1:8001/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "https://docs.google.com/forms/d/e/sebi-kyc-otp-verify/viewform", "fetch_webpages": false, "lookup_domain_age": false}')
check_json "Hosted phishing form (score=0.7, is_typosquat=false, hosted=true)" \
  'd["url_risk_score"] == 0.7 and d["url_analyses"][0]["is_typosquat"] is False and d["url_analyses"][0]["is_hosted_phishing_platform"] is True' \
  "$RESP"

# Test D1: Benign Google Drive link (verifies no Google Pay typosquat collision)
RESP=$(curl -s -X POST http://127.0.0.1:8001/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "https://drive.google.com/file/d/abc", "fetch_webpages": false, "lookup_domain_age": false}')
check_json "Benign Google Drive link (score=0.0, is_typosquat=false)" \
  'd["url_risk_score"] == 0.0 and d["url_analyses"][0]["is_typosquat"] is False' \
  "$RESP"

# Test D2: Legitimate official SEBI subdomain (false positive check)
RESP=$(curl -s -X POST http://127.0.0.1:8001/analyze/url \
  -H "Content-Type: application/json" \
  -d '{"url": "https://scores.sebi.gov.in/Welcome.html", "fetch_webpages": false, "lookup_domain_age": false}')
check_json "Official SEBI subdomain (score=0.0, all flags false)" \
  'd["url_risk_score"] == 0.0 and d["url_analyses"][0]["is_typosquat"] is False and d["url_analyses"][0]["is_homoglyph"] is False' \
  "$RESP"

echo ""
echo "--- 6. Live QR Analyzer Tests (POST /analyze/qr on port 8001) ---"

# Test E: UPI Refund vs Pay mismatch using local sample inside PRISM-main/prism_qr_samples/
RESP=$(curl -s -X POST http://127.0.0.1:8001/analyze/qr \
  -F "file=@./prism_qr_samples/test_upi_refund_scam.png" \
  -F "context_text=Scan this SEBI QR code and enter UPI PIN to receive your Rs 5000 refund" \
  -F "fetch_webpages=false" \
  -F "lookup_domain_age=false")
check_json "UPI refund vs pay QR mismatch (zxing-cpp, VPA, Rs 5000, score=0.92)" \
  'd["qr_analysis"]["qr_detected"] is True and find(d, "decoder_engine") == "zxing-cpp" and find(d, "payload_type") == "payment_intent" and find(d, "vpa") == "sebi.refunddesk@okaxis" and find(d, "amount") == 5000.0 and d["qr_mismatch_score"] == 0.92' \
  "$RESP"

# Test F: Quishing QR decoded and forwarded to Module 3 URL Analyzer
RESP=$(curl -s -X POST http://127.0.0.1:8001/analyze/qr \
  -F "file=@./prism_qr_samples/test_quishing_url.png" \
  -F "fetch_webpages=false" \
  -F "lookup_domain_age=false")
check_json "Quishing QR -> URL Analyzer forwarding (url=1.0, qr=0.9, target=sebi.gov.in)" \
  'd["qr_analysis"]["qr_detected"] is True and find(d, "decoder_engine") == "zxing-cpp" and d["url_risk_score"] == 1.0 and d["qr_mismatch_score"] == 0.9 and d["url_analyses"][0]["is_typosquat"] is True and d["url_analyses"][0]["target_spoofed"] == "sebi.gov.in"' \
  "$RESP"

echo ""
echo "=============================================================================="
echo "VERIFICATION COMPLETE | PASSED: $PASS | FAILED: $FAIL"
echo "=============================================================================="
test "$FAIL" -eq 0
