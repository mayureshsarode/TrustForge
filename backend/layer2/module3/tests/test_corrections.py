"""
Regression tests for the QR/UPI/URL audit defects.
Uses real generated QR images; all DNS and HTTP responses are local fixtures.
"""

from __future__ import annotations

import asyncio
import io
import time

import cv2
import httpcore
import numpy as np
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from PIL import Image

from layer2.module1.scripts import url_analyzer as module1_urls
from layer2.module3 import pipeline as pipeline_module
from layer2.module3 import webpage_inspector
from layer2.module3.context_checker import evaluate_context_match
from layer2.module3.payload_classifier import classify_qr_payload
from layer2.module3.pipeline import LinkQrPaymentPipeline
from layer2.module3.qr_decoder import ImageValidationError, decode_qr_image, load_validated_image
from layer2.module3.router import router
from layer2.module3.ssrf_guard import is_ip_blocked, validate_url_safe
from layer2.module3.upi_analyzer import crc16_ccitt_false, parse_payment_payload, payment_risk_score
from layer2.module3.url_analyzer import evaluate_url_static, extract_urls_from_text
from layer2.shared import url_intelligence

SHOP = "upi://pay?pa=shop@okaxis&pn=Shop&am=100&cu=INR"
PUBLIC_DNS = lambda host, port: ["93.184.216.34"]  # noqa: E731


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Any real domain-age lookup is a test bug."""
    monkeypatch.delenv("PRISM_ENABLE_LIVE_FETCH", raising=False)
    monkeypatch.setattr(pipeline_module, "lookup_domain_age_safe", lambda domain: (None, "unknown"))


def qr(payload: str) -> np.ndarray:
    matrix = cv2.QRCodeEncoder.create().encode(payload)
    padded = cv2.copyMakeBorder(matrix, 6, 6, 6, 6, cv2.BORDER_CONSTANT, value=255)
    return cv2.resize(padded, None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST)


def encode(image: np.ndarray, ext: str = ".png") -> bytes:
    return cv2.imencode(ext, image)[1].tobytes()


def damaged_qr() -> np.ndarray:
    """Finder patterns intact, data area scrambled beyond error correction."""
    image, rng = qr("https://example.com/1").copy(), np.random.RandomState(1)
    size = image.shape[0] // 8
    for row in range(15, size - 6):
        for col in range(15, size - 6):
            if rng.rand() < 0.5:
                cell = image[row * 8: row * 8 + 8, col * 8: col * 8 + 8]
                cell[:] = 255 - cell
    return image


def analyze(**kwargs):
    kwargs.setdefault("run_ocr_on_image", False)
    return asyncio.run(LinkQrPaymentPipeline().analyze(**kwargs))


@pytest.fixture(scope="module")
def client():
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


# ---------------------------------------------------------------- image input


@pytest.mark.parametrize("ext", [".png", ".jpg", ".webp"])
def test_supported_formats_decode(ext):
    outcome = decode_qr_image(encode(qr(SHOP), ext))
    assert outcome.status == "decoded"
    assert [o.raw_payload for o in outcome.occurrences] == [SHOP]


@pytest.mark.parametrize(
    "data, code",
    [
        (b"", "empty_file"),
        (b"not an image", "invalid_image"),
        (encode(qr(SHOP))[:200], "invalid_image"),
        (b"x" * (5 * 1024 * 1024 + 1), "file_too_large"),
        (encode(qr(SHOP), ".bmp"), "invalid_image"),
    ],
    ids=["empty", "junk", "truncated", "oversized", "bmp"],
)
def test_unacceptable_images_are_rejected(data, code):
    with pytest.raises(ImageValidationError) as err:
        load_validated_image(data)
    assert err.value.code == code


def test_pixel_bomb_is_rejected_before_decoding():
    buffer = io.BytesIO()
    Image.new("1", (9000, 9000)).save(buffer, "PNG")  # 81 MP in a few KB
    assert len(buffer.getvalue()) < 100_000
    with pytest.raises(ImageValidationError) as err:
        load_validated_image(buffer.getvalue())
    assert err.value.code == "image_dimensions_too_large"


def test_non_qr_barcode_is_not_accepted():
    # Code 128 "PRISM" as module widths, drawn directly
    widths = "211214" "231131" "231113" "213113" "213311" "311123" "331112" "2331112"
    row = np.concatenate([np.full(int(w) * 4, 0 if i % 2 == 0 else 255, np.uint8) for i, w in enumerate(widths)])
    image = cv2.copyMakeBorder(np.tile(row, (160, 1)), 60, 60, 60, 60, cv2.BORDER_CONSTANT, value=255)
    assert decode_qr_image(encode(image)).status == "no_qr"


def test_identical_physical_qrs_are_both_preserved_with_positions():
    out = analyze(image_bytes=encode(np.hstack([qr(SHOP), qr(SHOP)])))
    assert (out.qr_analysis.qr_count, out.qr_analysis.unique_payload_count) == (2, 1)
    left, right = out.qr_analysis.payloads[0].occurrences
    assert left.bounding_box[0][0] < right.bounding_box[0][0]


def test_easy_qr_does_not_hide_low_contrast_qr():
    faint = (qr("https://example.org/2") // 16 + 120).astype(np.uint8)
    easy = qr("https://example.com/1")
    outcome = decode_qr_image(encode(np.hstack([easy, faint])))
    assert {o.raw_payload for o in outcome.occurrences} == {"https://example.com/1", "https://example.org/2"}


def test_decode_statuses_are_distinguished():
    blank = np.full((400, 400), 255, np.uint8)
    assert decode_qr_image(encode(blank)).status == "no_qr"
    assert decode_qr_image(encode(damaged_qr())).status == "unreadable_qr"
    good = qr("https://example.org/2")
    assert decode_qr_image(encode(np.hstack([good, damaged_qr()]))).status == "partial"


def test_endpoint_rejects_bad_uploads(client):
    png = encode(qr(SHOP))
    cases = [
        (("a.png", b"junk", "image/png"), 422, "invalid_image"),
        (("a.txt", png, "text/plain"), 415, "unsupported_extension"),
        (("a.png", png, "application/pdf"), 415, "unsupported_mime_type"),
        (("a.png", b"x" * (5 * 1024 * 1024 + 1), "image/png"), 413, "file_too_large"),
    ]
    for upload, status, code in cases:
        response = client.post("/analyze/qr", files={"file": upload})
        assert (response.status_code, response.json()["detail"]["code"]) == (status, code)


def test_unified_endpoint_keeps_text_findings_when_image_is_invalid(client):
    body = client.post(
        "/analyze/link-qr",
        files={"file": ("a.png", b"junk", "image/png")},
        data={"text": "Verify at https://sebii.gov.in/kyc", "lookup_domain_age": "false"},
    ).json()
    assert body["status"] == "partial" and body["verdict"] == "high_risk"
    assert body["qr_analysis"]["decode_status"] == "invalid_image"
    assert body["qr_risk_score"] is None and body["qr_mismatch_score"] is None


def test_invalid_image_alone_is_inconclusive(client):
    body = client.post("/analyze/link-qr", files={"file": ("a.png", b"junk", "image/png")}).json()
    assert (body["status"], body["verdict"]) == ("inconclusive", "unable_to_verify")
    assert body["url_risk_score"] is None


# ---------------------------------------------------------------- UPI


def codes(payload):
    return {f.code for f in parse_payment_payload(payload).validation.findings}


@pytest.mark.parametrize(
    "payload, code",
    [
        ("upi://pay?pa=notavpa&pn=X&am=10", "invalid_vpa"),
        ("upi://pay?pn=X&am=10", "missing_payee"),
        ("upi://pay?pa=a@ybl&pn=X&am=-5", "am_negative"),
        ("upi://pay?pa=a@ybl&pn=X&am=0", "am_not_positive"),
        ("upi://pay?pa=a@ybl&pn=X&am=NaN", "am_not_finite"),
        ("upi://pay?pa=a@ybl&pn=X&am=Infinity", "am_not_finite"),
        ("upi://pay?pa=a@ybl&pn=X&am=1e3", "am_malformed"),
        ("upi://pay?pa=a@ybl&pn=X&am=10&cu=USD", "invalid_currency"),
        ("upi://pay?pa=a@ybl&pn=X&mc=12AB", "invalid_merchant_code"),
        ("upi://pay?pa=a@ybl&pn=X&am=10&mam=20", "minimum_exceeds_amount"),
        ("upi://pay?pa=a@ybl&pn=X&am=10&am=5000", "conflicting_parameter"),
        ("upi://pay?pa=a%2540ybl&pn=X", "double_encoded_payee"),
        ("upi://mandate?pa=a@ybl&pn=X&am=10&recur=SOMETIMES", "invalid_recur"),
        ("upi://mandate?pa=a@ybl&pn=X&am=10&recur=MONTHLY&validitystart=01022027&validityend=01012027", "invalid_mandate_period"),
    ],
)
def test_invalid_upi_is_detected(payload, code):
    assert code in codes(payload)
    assert parse_payment_payload(payload).validation.structure_status == "invalid"


def test_unsupported_action_is_not_called_invalid_or_malicious():
    info = parse_payment_payload("upi://foo?pa=a@ybl")
    assert info.validation.structure_status == "unsupported"
    assert payment_risk_score(info) is None


@pytest.mark.parametrize(
    "payload",
    [
        SHOP,
        "upi://pay?pa=9876543210@ybl&pn=A&am=&mam=null",
        "upi:pay?pa=a.b-c@okhdfcbank&pn=X",
        "tez://upi/pay?pa=a@okaxis&pn=X&mc=5411",
        "upi://pay?pa=12345678@HDFC0000001.ifsc.npci&pn=X",
        "upi://pay?pa=a@ybl&pn=%E0%A4%B0%E0%A4%BE%E0%A4%AE",
    ],
)
def test_ordinary_upi_payloads_are_valid(payload):
    info = parse_payment_payload(payload)
    assert info.validation.structure_status == "valid", info.validation.findings
    assert payment_risk_score(info) == 0.0
    assert info.validation.identity_status == "not_verified"


def test_mandate_terms_are_read_rather_than_assumed_recurring():
    base = "upi://mandate?pa=a@ybl&pn=X&am=10&validitystart=01012027&validityend=01022027&recur="
    assert parse_payment_payload(base + "ONETIME").mandate.is_recurring is False
    assert parse_payment_payload(base + "MONTHLY").mandate.is_recurring is True


def test_urls_are_extracted_from_every_field():
    info = parse_payment_payload("upi://pay?pa=a@ybl&pn=X&url=https://a.example/1&tn=see%20https://b.example/2")
    assert info.embedded_urls == ["https://a.example/1", "https://b.example/2"]


def test_bharatqr_checksum():
    body = "00020101021126240006in.org0110pay@okaxis520454115303356540510.005802IN5904Shop6004Pune6304"
    good = body + f"{crc16_ccitt_false(body.encode()):04X}"
    assert parse_payment_payload(good).validation.structure_status == "valid"
    assert "crc_mismatch" in codes(good.replace("10.00", "90.00"))


def test_bait_words_do_not_match_inside_ordinary_names():
    assert payment_risk_score(parse_payment_payload("upi://pay?pa=x@ybl&pn=Urbia%20Healthcare%20Taxi")) == 0.0
    assert payment_risk_score(parse_payment_payload("upi://pay?pa=refunddesk@ybl&pn=X")) == 0.75


# ---------------------------------------------------------------- context


def match(text, payload=SHOP, **kwargs):
    kind, info, _ = classify_qr_payload(payload)
    return evaluate_context_match(payload, kind, info, context_text=text, **kwargs)


@pytest.mark.parametrize(
    "text",
    [
        "Pay INR 100 to Shop immediately.",
        "Never scan QR to receive a refund. Pay INR 100 to Shop.",
        "Never scan a QR, or enter your PIN, to receive money. Pay Rs.100 to Shop",
        "Beware of refund scams. Pay Rs 100 to Shop",
        "Pay Rs 100 from your HDFC account to Shop via PhonePe",
        "Bill Rs 80, GST Rs 20, total Rs 100. Pay to Shop",
    ],
)
def test_legitimate_instructions_are_consistent(text):
    assert match(text).score == 0.0


@pytest.mark.parametrize(
    "text",
    [
        "Scan to receive your refund",
        "Don't worry, scan to receive your refund",
        "This is not a scam, scan to get your cashback",
        "Scan and pay to receive your refund of Rs 5000",
        "Paise milenge, scan karo",
    ],
)
def test_receive_claims_contradict_payment(text):
    assert match(text).score >= 0.9


def test_amount_mismatch_in_both_directions():
    assert match("Pay INR 200").score == 0.60
    assert match("Pay INR 10").score == 0.90
    assert match("Pay Rs 50", "upi://pay?pa=a@ybl&pn=X&mam=500").score == 0.75


def test_multiple_unmatched_amounts_are_ambiguous_not_a_contradiction():
    result = match("Items Rs 80, Rs 30")
    assert (result.score, result.status) == (None, "ambiguous")


def test_beneficiary_mismatch():
    assert match("Pay Ramesh Electricals").score == 0.60
    assert match("Pay Rs 100 to other@ybl").score == 0.80
    assert match("SBI account charges", "upi://pay?pa=ravi@oksbi&pn=Ravi").score == 0.75


def test_missing_context_is_undetermined():
    for text in ("", "hello friend"):
        assert match(text).score is None


def test_mandate_versus_one_time_payment():
    mandate = "upi://mandate?pa=n@ybl&pn=Netflix&am=199&recur=MONTHLY&validitystart=01012027&validityend=01012028"
    assert match("Pay one time fee Rs 199", mandate).score == 0.75
    assert match("Netflix subscription Rs 199", mandate).score == 0.0


def test_claimed_organisation_versus_destination():
    url = "https://bit.ly/sebi"
    assert match("SEBI notice", url, destinations=["sebi.gov.in"]).score == 0.0
    assert match("SEBI notice", url, destinations=["evil.example"]).score == 0.75
    assert match("SEBI notice", url, destinations=[None]).score is None


# ---------------------------------------------------------------- shared URL analyzer


def test_module1_public_api_is_preserved():
    result = module1_urls.analyze_urls("Verify at https://sebii.gov.in/kyc or https://www.nseindia.com/x")
    assert set(result) == {"urls_found", "suspicious_urls", "is_url_threat"}
    assert [s["target_spoofed"] for s in result["suspicious_urls"]] == ["sebi.gov.in"]
    assert module1_urls.get_effective_domain("https://a.sebi.gov.in") == "sebi.gov.in"
    assert module1_urls.is_typosquat("zer0dha.com", *module1_urls.score_against_whitelist("zer0dha.com"))


def test_both_modules_use_one_implementation():
    assert module1_urls.extract_urls is url_intelligence.extract_urls
    assert evaluate_url_static is url_intelligence.evaluate_url_static
    for domain in ("paytm.com", "uidai.gov.in", "hdfc.bank.in", "phonepe.com"):
        assert not module1_urls.analyze_urls(f"https://{domain}/x")["is_url_threat"], domain
        assert evaluate_url_static(f"https://{domain}/x").score == 0.0, domain


def test_one_link_is_analysed_once():
    assert extract_urls_from_text("go to https://sebii.gov.in/kyc?x=1.") == ["https://sebii.gov.in/kyc?x=1"]
    out = analyze(
        image_bytes=encode(qr("https://SEBII.gov.in/kyc")),
        text="https://sebii.gov.in/kyc", explicit_urls=["sebii.gov.in/kyc"],
    )
    assert len(out.url_analyses) == 1
    assert out.url_analyses[0].sources == ["qr", "explicit", "text"]
    assert out.url_analyses[0].qr_payload_indexes == [0]


@pytest.mark.parametrize("url", ["http://[bad", "https://", "http://a.com:99999/"])
def test_malformed_url_is_reported_not_raised(url):
    out = analyze(explicit_urls=[url])
    assert out.url_analyses[0].analysis_status == "invalid_url"
    assert out.url_risk_score is None and out.verdict == "unable_to_verify"


def test_unsupported_scheme_has_no_score():
    out = analyze(explicit_urls=["ftp://files.example/x"])
    assert out.url_risk_score is None and out.status == "inconclusive"


def test_domain_age_lookup_is_strictly_bounded(monkeypatch):
    monkeypatch.setattr(url_intelligence, "_rdap_domain_age", lambda d, timeout: time.sleep(2))
    monkeypatch.setattr(url_intelligence, "_whois_domain_age", lambda d: time.sleep(2))
    started = time.monotonic()
    assert url_intelligence.lookup_domain_age_safe("slow-lookup.example", timeout=0.1) == (None, "unknown")
    assert time.monotonic() - started < 0.6


# ---------------------------------------------------------------- redirects and fetching


def fetch(routes, url="https://start.example/", **kwargs):
    async def fetcher(target):
        reply = routes[target]
        if isinstance(reply, Exception):
            raise reply
        return reply

    return analyze(explicit_urls=[url], fetch_webpages=True, resolver=PUBLIC_DNS, fetcher=fetcher, **kwargs)


OK = (200, {"Content-Type": "text/html"}, b"<html>hello</html>")


def test_intermediate_redirect_domain_is_scored():
    out = fetch({
        "https://start.example/": (302, {"Location": "https://sebii.gov.in/x"}, b""),
        "https://sebii.gov.in/x": (302, {"Location": "https://benign.example/"}, b""),
        "https://benign.example/": OK,
    })
    assert out.url_risk_score >= 0.8
    assert any(r.startswith("Intermediate redirect:") for r in out.url_analyses[0].risk_reasons)


@pytest.mark.parametrize(
    "reply, status",
    [
        ((500, {}, b"oops"), "http_error"),
        ((404, {}, b"<html></html>"), "http_error"),
        (TimeoutError("timed out"), "timeout"),
        ((302, {"Location": "https://start.example/"}, b""), "redirect_loop"),
        ((200, {}, b'<meta http-equiv="refresh" content="0;url=https://x.example">'), "client_redirect"),
        ((403, {}, b""), "login_wall"),
    ],
)
def test_incomplete_inspection_is_never_success(reply, status):
    out = fetch({"https://start.example/": reply})
    assert out.url_analyses[0].fetch_status == status
    assert out.status == "partial" and out.verdict == "unable_to_verify"


def test_redirect_limit_is_reported():
    routes = {f"https://start.example/{i}": (302, {"Location": f"/{i + 1}"}, b"") for i in range(10)}
    out = fetch(routes, url="https://start.example/0")
    assert out.url_analyses[0].fetch_status == "redirect_limit"
    assert out.verification_status == "partial"


def test_dns_failure_is_not_treated_as_an_attack():
    def no_dns(host, port):
        raise OSError("no such host")

    out = analyze(explicit_urls=["https://start.example/"], fetch_webpages=True, resolver=no_dns, fetcher=lambda u: None)
    assert out.url_analyses[0].fetch_status == "dns_error" and out.url_risk_score == 0.0
    assert out.verdict == "unable_to_verify"


def test_one_failing_url_does_not_discard_others(monkeypatch):
    original = pipeline_module.evaluate_url_static

    def flaky(url):
        if "boom" in url:
            raise RuntimeError("boom")
        return original(url)

    monkeypatch.setattr(pipeline_module, "evaluate_url_static", flaky)
    out = analyze(explicit_urls=["https://boom.example/", "https://sebii.gov.in/"])
    assert [u.analysis_status for u in out.url_analyses] == ["error", "analyzed"]
    assert out.verdict == "high_risk" and out.status == "partial"


def test_live_fetch_is_disabled_by_default(monkeypatch):
    async def forbidden(*args, **kwargs):
        raise AssertionError("network used")

    monkeypatch.setattr(webpage_inspector, "_pinned_get", forbidden)
    out = analyze(explicit_urls=["https://start.example/"], fetch_webpages=True)
    assert out.url_analyses[0].fetch_status == "skipped"


def test_connection_uses_the_validated_address_only():
    """DNS rebinding: the hostname must not be resolved again when connecting."""
    dialed = []

    class Recorder(httpcore.AsyncNetworkBackend):
        async def connect_tcp(self, host, port, **kwargs):
            dialed.append(host)
            raise httpcore.ConnectError("stop here")

    with pytest.raises(httpcore.ConnectError):
        asyncio.run(webpage_inspector._pinned_get("https://a.example/", ("93.184.216.34",), 1, 1000, Recorder()))
    assert dialed == ["93.184.216.34"]
    with pytest.raises(httpcore.ConnectError):
        asyncio.run(webpage_inspector._pinned_get("https://a.example/", ("10.0.0.1",), 1, 1000, Recorder()))
    assert dialed == ["93.184.216.34"]


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "::ffff:10.0.0.1", "2002:7f00:1::"])
def test_internal_addresses_are_blocked(ip):
    assert is_ip_blocked(ip)[0]
    assert validate_url_safe("https://x.example/", resolver=lambda h, p: ["93.184.216.34", ip]).category == "internal"


# ---------------------------------------------------------------- aggregation


def test_url_risk_is_not_copied_into_mismatch():
    out = analyze(image_bytes=encode(qr("https://sebii.gov.in/kyc")))
    assert out.url_risk_score >= 0.8
    assert out.qr_mismatch_score is None and out.qr_risk_score is None


def test_payment_risk_is_not_reported_as_mismatch():
    out = analyze(image_bytes=encode(qr("upi://pay?pa=refunddesk@ybl&pn=X&am=10")))
    assert (out.qr_risk_score, out.qr_mismatch_score, out.url_risk_score) == (0.75, None, None)
    assert out.verdict == "high_risk"


@pytest.mark.parametrize("payload", ["upi://pay?pa=bad&am=-5&cu=USD", "upi://foo?am=5", "WIFI:S:x;;", "hello"])
def test_unassessable_payloads_are_inconclusive(payload):
    out = analyze(image_bytes=encode(qr(payload)))
    assert out.verdict == "unable_to_verify"
    assert out.qr_risk_score is None


def test_clean_consistent_payment_is_complete():
    out = analyze(image_bytes=encode(qr(SHOP)), text="Pay INR 100 to Shop immediately.")
    assert (out.status, out.verdict) == ("success", "no_risk_indicators")
    assert (out.qr_risk_score, out.qr_mismatch_score) == (0.0, 0.0)
    assert any("not verified" in item for item in out.limitations)
    assert out.safe_actions


def test_text_without_links_is_not_applicable():
    out = analyze(text="hello there")
    assert (out.status, out.verdict, out.url_risk_score) == ("success", "not_applicable", None)


def test_url_limit_is_reported():
    out = analyze(explicit_urls=[f"https://site{i}.example/" for i in range(7)])
    assert "urls_not_analyzed" in {n.code for n in out.incomplete_reasons}
    assert out.verdict == "unable_to_verify"


@pytest.mark.parametrize(
    "name, mime, ok",
    [
        ("a.jpg", "image/jpeg", True), ("a.jpeg", "image/jpg", True), ("a.jpg", "application/octet-stream", True),
        ("a.png", "image/png", False), ("a.png", "image/jpeg", False), ("a.jpg", "image/png", False),
    ],
)
def test_declared_image_type_must_match_content(name, mime, ok):
    app = FastAPI()
    app.include_router(router)
    jpeg = encode(np.full((60, 60, 3), 255, np.uint8), ".jpg")
    response = TestClient(app).post("/analyze/qr", files={"file": (name, jpeg, mime)})
    if ok:
        assert response.status_code == 200
    else:
        assert response.status_code == 415
        assert response.json()["detail"]["code"] == "image_type_mismatch"


@pytest.mark.parametrize("text, expected", [
    ("Update at http://sbi-\nkyc-update.xyz or call", "Update at http://sbi-kyc-update.xyz or call"),
    ("Open https://sbikyc\nupdate.xyz now", "Open https://sbikycupdate.xyz now"),
    ("Open https://a.example/\npay?id=5 now", "Open https://a.example/pay?id=5 now"),
    ("Visit https://sbi.co.in\nCall us today", "Visit https://sbi.co.in Call us today"),
    ("Visit https://sbi.co.in/\nThank you.", "Visit https://sbi.co.in/ Thank you."),
    ("Visit https://sbi.co.in.\nThank you", "Visit https://sbi.co.in. Thank you"),
])
def test_links_wrapped_in_a_screenshot_are_rejoined(text, expected):
    from layer2.module3.qr_decoder import join_ocr_lines
    assert join_ocr_lines(text) == expected


def test_mixed_script_ocr_mistakes_are_undone():
    from layer2.module3.qr_decoder import fix_mixed_script
    assert "तुमचा OTP सांगा" in fix_mixed_script("तुमचे खाते आज बंद होईल. लगेच तुमचा 017 सांगा.")
    assert fix_mixed_script("Read the OTP aloud क्क") == "Read the OTP aloud "
    assert fix_mixed_script("Pay Rs 017 today") == "Pay Rs 017 today"
