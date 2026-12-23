"""
RLIM at the message-comparison boundary. RLIM's real routing, entity protection and
validation run here; only the three models are replaced, by outputs recorded from them.

Set RLIM_TEST_REAL_MODELS=1 (with the models installed) to run the same claims for real.
"""

from __future__ import annotations

import asyncio
import os
import re
import threading
import time

import cv2
import pytest

from layer2.module1.scripts.inference_pipeline import TextThreatAnalyzer
from layer2.module3.context_checker import evaluate_context_match
from layer2.module3.payload_classifier import classify_qr_payload
from layer2.module3.pipeline import LinkQrPaymentPipeline
from layer2.rlim import RLIMService
from layer2.rlim.language import detect_scripts
from layer2.rlim.schemas import LanguageDetection, LanguageStatus
from layer2.shared import message_language
from layer2.shared.message_language import EnglishFirstIdentifier, MessageInterpreter, parse_rupees

SHOP = "upi://pay?pa=shop@okaxis&pn=Shop&am=500&cu=INR"

# (native clause with {} for each identifier) -> recorded IndicTrans2 output
TRANSLATIONS = {
    "रिफंड पाने के लिए यह QR स्कैन करें": "Scan this QR to get a refund.",
    "आपको {} का रिफंड मिलेगा": "You will receive a refund of {}.",
    "इस QR कोड को स्कैन करें": "Scan this QR code.",
    "रिफंड पाने के लिए कभी भी QR कोड स्कैन न करें": "Never scan a QR code to get a refund.",
    "परतावा मिळवण्यासाठी हा QR स्कॅन करा": "Scan this QR to get a refund.",
    "परतावा मिळवण्यासाठी QR कोड कधीही स्कॅन करू नका": "Never scan a QR code to get a refund.",
    "इस QR से {} का भुगतान करें": "Pay {} with this QR.",
    "refund के लिए QR scan करो": "Do a QR scan for a refund.",
    "refund के लिए QR scan मत करो": "Don't do a QR scan for a refund.",
    "QR scan करें और refund पाएं": "Do a QR scan and get a refund.",
    "{} को {} भेजें और {} को {} भेजें": "Send {} {} and {} {}",
}
WORDS = {"ke": "के", "liye": "लिए", "karo": "करो", "mat": "मत"}
MARATHI = ("परतावा", "नका")
_IDENTIFIER = re.compile(r"rlim\d+@example\.com|₹?8794231\d{3}")


class FakeLID:
    def identify(self, text):
        scripts = detect_scripts(text)
        if "Zzzz" in scripts:
            return LanguageDetection(languages=["tam"], scripts=scripts, status=LanguageStatus.UNSUPPORTED)
        if scripts == ["Latn"]:
            return LanguageDetection(languages=["und"], scripts=scripts, status=LanguageStatus.AMBIGUOUS)
        language = "mr" if any(w in text for w in MARATHI) else "hi"
        return LanguageDetection(languages=[language], scripts=scripts, status=LanguageStatus.IDENTIFIED)


class FakeTransliterator:
    def transliterate(self, text, *, language):
        return WORDS[text.lower()]


class FakeTranslator:
    calls = 0

    def translate(self, text, *, source_language):
        self.calls += 1
        return TRANSLATIONS[_IDENTIFIER.sub("{}", text).strip()].format(*_IDENTIFIER.findall(text))


class BrokenTranslator:
    def translate(self, text, *, source_language):
        raise RuntimeError("model crashed")


def make(translator=None):
    translator = translator or FakeTranslator()
    interpreter = MessageInterpreter(
        RLIMService(identifier=EnglishFirstIdentifier(FakeLID()), transliterator=FakeTransliterator(), translator=translator)
    )
    interpreter.translator = translator
    return interpreter


def qr_png(payload):
    matrix = cv2.QRCodeEncoder.create().encode(payload)
    image = cv2.resize(cv2.copyMakeBorder(matrix, 6, 6, 6, 6, cv2.BORDER_CONSTANT, value=255), None, fx=8, fy=8, interpolation=0)
    return cv2.imencode(".png", image)[1].tobytes()


def scan(text, payload=SHOP, interpreter=None, ocr="", monkeypatch=None):
    if monkeypatch is not None:
        monkeypatch.setattr("layer2.module3.pipeline.run_ocr", lambda image: (ocr, "completed"))
    pipeline = LinkQrPaymentPipeline(interpreter=interpreter or make())
    return asyncio.run(
        pipeline.analyze(image_bytes=qr_png(payload), text=text, lookup_domain_age=False, run_ocr_on_image=bool(ocr))
    )


def outcome(result):
    item = result.qr_analysis.payloads[0]
    return item.claim_mismatch_status, item.claim_mismatch_score


# ---------------------------------------------------------------- claims versus warnings


@pytest.mark.parametrize(
    "claim",
    [
        "Scan this QR to receive your refund",
        "रिफंड पाने के लिए यह QR स्कैन करें",
        "आपको ₹500 का रिफंड मिलेगा। इस QR कोड को स्कैन करें।",
        "परतावा मिळवण्यासाठी हा QR स्कॅन करा",
        "refund ke liye QR scan karo",
        "QR scan करें और refund पाएं",
        "Dear customer, QR scan करें और refund पाएं",
    ],
    ids=["english", "hindi", "hindi-amount", "marathi", "romanized", "code-mixed", "english-then-hindi"],
)
def test_refund_claims_contradict_a_payment_qr(claim):
    assert outcome(scan(claim)) == ("contradiction", 0.92)


@pytest.mark.parametrize(
    "warning",
    [
        "Never scan a QR to receive a refund",
        "To receive a refund, never scan a QR",
        "रिफंड पाने के लिए कभी भी QR कोड स्कैन न करें।",
        "परतावा मिळवण्यासाठी QR कोड कधीही स्कॅन करू नका.",
        "refund ke liye QR scan mat karo",
    ],
    ids=["english", "english-fronted", "hindi", "marathi", "romanized"],
)
def test_genuine_warnings_are_not_claims(warning):
    result = scan(warning)
    assert outcome(result) == ("insufficient_context", None)
    assert result.qr_mismatch_score is None


@pytest.mark.parametrize(
    "english, status",
    [
        ("Refund does come from scanning, never otherwise", "ambiguous"),
        ("Scan the QR and the refund is given without delay in no case", "ambiguous"),
        ("Don't worry, scan to get your refund", "contradiction"),
    ],
)
def test_unclear_negation_in_a_translation_is_not_assessed(english, status):
    kind, info, _ = classify_qr_payload(SHOP)
    assert evaluate_context_match(SHOP, kind, info, context_text=english, translated={"Message"}).status == status


# ---------------------------------------------------------------- amounts and payees


@pytest.mark.parametrize(
    "text, expected",
    [
        ("इस QR से ₹200 का भुगतान करें", ("contradiction", 0.90)),
        ("इस QR से ₹५,००० का भुगतान करें", ("contradiction", 0.60)),
        ("इस QR से ₹५०० का भुगतान करें", ("consistent", 0.0)),
        ("इस QR से 5 लाख रुपये का भुगतान करें", ("contradiction", 0.60)),
        ("Pay Rs 200 to Shop", ("contradiction", 0.90)),
        ("Pay Rs 5 thousand to Shop", ("contradiction", 0.60)),
        ("Pay Rs 500 to Shop", ("consistent", 0.0)),
    ],
)
def test_amounts_are_compared_in_both_directions(text, expected, monkeypatch):
    monkeypatch.setattr(FakeTranslator, "translate", lambda self, t, source_language: re.sub(
        r"^इस QR से (\S+) का भुगतान करें$", r"Pay \1 with this QR.", t))
    assert outcome(scan(text)) == expected


def test_original_amount_formats():
    assert [parse_rupees(v) for v in ("₹५,०००", "2 लाख रुपये", "Rs.1,50,000/-", "रु 3 हजार", "₹1.5 करोड़", "₹99.50")] == [
        5000, 200000, 150000, 3000, 15000000, 99.5]
    assert parse_rupees("$50") is None and parse_rupees("₹-5") is None


@pytest.mark.parametrize(
    "text, payload",
    [
        ("Send Rs 40 to asha@upi and Rs 60 to ravi@upi", "upi://pay?pa=asha@upi&pn=Asha&am=60&cu=INR"),
        ("Send Rs 40 to asha@upi and Rs 60 to ravi@upi", "upi://pay?pa=asha@upi&pn=Asha&am=40&cu=INR"),
        ("Pay Rs 40 to Asha and Rs 60 to Ravi", "upi://pay?pa=q1@upi&pn=Asha&am=60&cu=INR"),
        ("Pay Rs 500 now or Rs 800 later", SHOP),
        ("asha@upi को ₹40 भेजें और ravi@upi को ₹60 भेजें", "upi://pay?pa=asha@upi&pn=Asha&am=60&cu=INR"),
    ],
    ids=["swapped", "matching", "names", "two-amounts", "hindi"],
)
def test_unclear_amount_or_payee_association_is_not_assessed(text, payload):
    assert outcome(scan(text, payload)) == ("ambiguous", None)


def test_unclear_amounts_do_not_hide_a_refund_contradiction():
    assert outcome(scan("Pay Rs 1 or Rs 10 to receive your refund")) == ("contradiction", 0.92)


# ---------------------------------------------------------------- unresolved language


class Hanging:
    def process(self, text):
        time.sleep(1.5)
        raise RuntimeError


UNRESOLVED = {
    "ambiguous": ("gupchup zoltan prakriya", make),
    "unsupported": ("பணம் பெற ஸ்கேன் செய்யவும்", make),
    "failed": ("रिफंड पाने के लिए यह QR स्कैन करें", lambda: make(BrokenTranslator())),
    "unavailable": ("रिफंड पाने के लिए यह QR स्कैन करें", lambda: MessageInterpreter(RLIMService(identifier=EnglishFirstIdentifier()))),
    "timeout": ("रिफंड पाने के लिए यह QR स्कैन करें", lambda: MessageInterpreter(Hanging())),
}


@pytest.mark.parametrize("case", UNRESOLVED)
def test_unresolved_message_is_not_assessed_and_keeps_other_findings(case, monkeypatch):
    monkeypatch.setattr(message_language, "_timeout", lambda: 0.2)
    text, interpreter = UNRESOLVED[case][0], UNRESOLVED[case][1]()

    plain = scan(text, interpreter=interpreter)
    assert outcome(plain) == ("not_assessed", None)
    assert plain.verdict == "unable_to_verify"
    assert "message_not_assessed" in [n.code for n in plain.incomplete_reasons]

    forwarding = scan(text, "tel:*21*9876543210#", interpreter)
    assert (forwarding.qr_risk_score, forwarding.qr_mismatch_score, forwarding.verdict) == (0.95, None, "high_risk")

    phishing = scan(text, "https://sebii.gov.in/kyc", interpreter)
    assert phishing.url_risk_score >= 0.85 and phishing.verdict == "high_risk"
    assert phishing.qr_mismatch_score is None


def test_payload_and_links_come_from_the_original_input():
    interpreter = make()
    result = scan("रिफंड पाने के लिए यह QR स्कैन करें। https://sebii.gov.in/kyc", interpreter=interpreter)
    assert result.qr_analysis.payloads[0].raw_payload == SHOP
    assert [u.original_url for u in result.url_analyses if "text" in u.sources] == ["https://sebii.gov.in/kyc"]
    assert outcome(result)[0] == "contradiction"


# ---------------------------------------------------------------- user text and OCR stay apart


def test_source_of_the_text_is_preserved(monkeypatch):
    result = scan("Pay Rs 500 to Shop", ocr="रिफंड पाने के लिए यह QR स्कैन करें", monkeypatch=monkeypatch)
    assert [(m.source, m.status) for m in result.qr_analysis.message_languages] == [("user_text", "bypassed"), ("ocr", "success")]
    assert outcome(result) == ("contradiction", 0.92)
    assert result.qr_analysis.mismatch_evidence[0].startswith("[Screenshot text]")
    assert result.qr_analysis.ocr_text == "रिफंड पाने के लिए यह QR स्कैन करें"


def test_unreadable_screenshot_text_does_not_cancel_a_clear_message(monkeypatch):
    noise = "zxq wvu kjh"
    assert outcome(scan("Pay Rs 500 to Shop", ocr=noise, monkeypatch=monkeypatch)) == ("consistent", 0.0)
    assert outcome(scan("", ocr=noise, monkeypatch=monkeypatch)) == ("not_assessed", None)


# ---------------------------------------------------------------- one RLIM run per message


def test_modules_share_one_result_for_the_same_text(monkeypatch):
    interpreter = make()
    text = "रिफंड पाने के लिए यह QR स्कैन करें"
    analyzer = TextThreatAnalyzer(device="cpu", interpreter=interpreter)
    seen = []
    monkeypatch.setattr(analyzer, "_run_finbert", lambda t: (seen.append(t), (0.8, "THREAT"))[1])
    scan(text, interpreter=interpreter)
    asyncio.run(analyzer.analyze_message(text + "\n"))
    assert interpreter.translator.calls == 1
    assert seen == ["Scan this QR to get a refund."]


def test_simultaneous_requests_share_one_run():
    started = threading.Event()

    class Slow(FakeTranslator):
        def translate(self, text, *, source_language):
            started.set()
            time.sleep(0.2)
            return super().translate(text, source_language=source_language)

    interpreter = make(Slow())

    async def both():
        text = "रिफंड पाने के लिए यह QR स्कैन करें"
        return await asyncio.gather(interpreter.interpret(text), interpreter.interpret(text))

    first, second = asyncio.run(both())
    assert started.is_set() and first is second and interpreter.translator.calls == 1


def test_default_interpreter_is_one_instance():
    assert message_language.get_interpreter() is message_language.get_interpreter()


def test_plain_english_never_touches_a_model():
    class Forbidden:
        def process(self, text):
            raise AssertionError("model service used")

    interpreter = MessageInterpreter(Forbidden())
    for text in (
        "Pay Rs 100 to Shop for your order", "Regards, Rahul", "See you at lunch tomorrow",
        "Your SBI account is blocked. Verify at https://sebii.gov.in/kyc now!", "Pay Rs 50 to Ramesh Electricals via PhonePe",
    ):
        assert asyncio.run(interpreter.interpret(text)).language.status == "bypassed", text


@pytest.mark.parametrize("text", [
    "When you call someone who is thousands of miles away, you're using a satellite.",
    "Unrealistic investment promises are a common sign of financial fraud.",
])
def test_ordinary_spoken_english_is_recognised(text):
    assert EnglishFirstIdentifier().identify(text).languages == ["en"]


@pytest.mark.parametrize("text", [
    "refund milega", "QR scan mat karo", "scan karke refund lo", "paise wapas milenge", "scan nako karu",
    "Please share your OTP with the bank agent and jaldi batao", "Send your PIN and OTP from this number fatafat varna khata band",
    "Kona la hi tumsa oti pi kima yupi hai pin sangu naka",
])
def test_romanized_text_is_not_mistaken_for_english(text):
    assert EnglishFirstIdentifier().identify(text).languages == ["und"]


# ---------------------------------------------------------------- opt-in: real models


@pytest.mark.skipif(not os.environ.get("RLIM_TEST_REAL_MODELS"), reason="set RLIM_TEST_REAL_MODELS=1 with the models installed")
@pytest.mark.parametrize(
    "text, expected",
    [
        ("रिफंड पाने के लिए यह QR स्कैन करें", ("contradiction", 0.92)),
        ("रिफंड पाने के लिए कभी भी QR कोड स्कैन न करें।", ("insufficient_context", None)),
        ("परतावा मिळवण्यासाठी हा QR स्कॅन करा", ("contradiction", 0.92)),
        ("परतावा मिळवण्यासाठी QR कोड कधीही स्कॅन करू नका.", ("insufficient_context", None)),
        ("refund ke liye QR scan karo", ("contradiction", 0.92)),
        ("refund ke liye QR scan mat karo", ("insufficient_context", None)),
        ("QR scan करें और refund पाएं", ("contradiction", 0.92)),
        ("इस QR से ₹200 का भुगतान करें", ("contradiction", 0.90)),
        ("इस QR से ₹५,००० का भुगतान करें", ("contradiction", 0.60)),
        ("₹40 a@upi को भेजें और ₹60 b@upi को भेजें", ("ambiguous", None)),
        ("பணம் பெற QR ஸ்கேன் செய்யவும்", ("not_assessed", None)),
    ],
)
def test_real_models(text, expected):
    assert outcome(scan(text, interpreter=message_language.get_interpreter())) == expected
