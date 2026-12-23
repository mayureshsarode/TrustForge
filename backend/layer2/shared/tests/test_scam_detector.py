from __future__ import annotations

import json

import pytest

from layer2.shared import scam_detector, scam_llm
from layer2.shared.scam_detector import detect_scam

SCAMS = {
    "fake_kyc": "Dear customer, your SBI account will be blocked today. Update your KYC immediately at http://sbi-kyc-update.xyz",
    "investment_scam": "Guaranteed 40% monthly returns! Join our VIP Telegram group for sure shot stock tips.",
    "credential_theft": "I am calling from SBI customer care. Share the OTP you received to unblock your card.",
    "qr_payment_scam": "Scan this QR code to receive your refund of Rs 5000.",
    "authority_threat": "This is CBI. An arrest warrant is issued. Stay on the video call. Transfer Rs 50,000 for verification.",
    "prize_scam": "Congratulations! You have won Rs 25 lakh in KBC lottery. Pay Rs 5000 processing fee to claim.",
    "job_scam": "Part time job: like YouTube videos and earn Rs 3000 daily. Message on Telegram t.me/jobs",
    "loan_scam": "Instant loan approved without documents. Pay Rs 1500 processing fee to release the amount.",
    "impersonation": "Hi Mum, my phone is broken, this is my new number. I need money urgently, please send Rs 20,000.",
    "utility_scam": "Your electricity will be disconnected tonight because your previous month bill was not updated. Contact our officer 8765432109.",
    "remote_access": "To process your refund please install AnyDesk. I am from Paytm support team.",
}

GENUINE = [
    "Your OTP for transaction of Rs 2,500 at Amazon is 482913. Do not share it with anyone. SBI never asks for OTP.",
    "Rs 1,200 debited from A/c XX1234 on 21-Dec to Swiggy. Not you? Call 18001234 or SMS BLOCK to 567676.",
    "Hi, are we still meeting for lunch tomorrow at 1?",
    "Your KYC is due for periodic update. Please visit your nearest branch. We never ask for OTP or PIN.",
    "Mutual fund investments are subject to market risks. Read all scheme related documents carefully.",
    "Never scan a QR code or enter your UPI PIN to receive a refund.",
    "Can you send me Rs 300 for yesterday's dinner? No hurry.",
    "For help call customer care on 1800 419 5959.",
    "Mom: Did you reach?\nMe: Yes, just now.\nMom: Did you pay the electricity bill?\nMe: Yes, paid Rs 900.",
]


@pytest.mark.parametrize("kind", SCAMS)
def test_scam_is_named_with_quoted_evidence(kind):
    result = detect_scam(SCAMS[kind])
    assert result["types"][0]["id"] == kind and result["score"] >= 0.6
    assert result["signs"] and all(s["quote"] in SCAMS[kind] for s in result["signs"])


@pytest.mark.parametrize("text", GENUINE)
def test_genuine_messages_and_warnings_are_not_flagged(text):
    result = detect_scam(text)
    assert result["types"] == [] and result["score"] < 0.25


def test_conditional_threat_is_not_a_warning():
    assert detect_scam("If you do not share your OTP, your account will be blocked")["types"][0]["id"] == "credential_theft"


def test_multi_turn_escalation():
    chat = ("Agent: Hello, I am calling from HDFC Bank.\nMe: Yes?\nAgent: Your KYC has expired and your account will be blocked.\n"
            "Me: What now?\nAgent: Please install the QuickSupport app.\nMe: Done.\nAgent: Now tell me the OTP you received.")
    result = detect_scam(chat)
    assert result["conversation_escalates"]
    assert [(s["turn"], s["stage"]) for s in result["conversation"]] == [(1, "contact"), (3, "pretext"), (5, "action"), (7, "theft")]


def test_phone_numbers_are_unverified_unless_listed(monkeypatch):
    monkeypatch.setattr(scam_detector, "_official_contacts", lambda: {"18001234": {"organisation": "SBI", "source": "https://sbi.co.in"}})
    found = detect_scam("Call 1800 1234 or +91 98765 43210")["phone_numbers"]
    assert [(p["number"], p["status"]) for p in found] == [("1800 1234", "official"), ("+91 98765 43210", "not_verified")]


def reply(monkeypatch, answer):
    monkeypatch.setenv("GROQ_API_KEY", "test")
    monkeypatch.setattr(scam_llm, "_ask", lambda prompt: answer)


def test_llm_can_raise_but_never_lower_the_score(monkeypatch):
    reply(monkeypatch, json.dumps({"scam_likelihood": 0.99, "types": ["job_scam", "made_up"], "reason": "x"}))
    raised = scam_llm.merge_opinion(detect_scam("hello there"), scam_llm.llm_opinion("hello there"))
    assert raised["score"] == 0.75 and [t["id"] for t in raised["types"]] == ["job_scam"]
    reply(monkeypatch, json.dumps({"scam_likelihood": 0.0, "types": [], "reason": "safe"}))
    before = detect_scam(SCAMS["fake_kyc"])["score"]
    assert scam_llm.merge_opinion(detect_scam(SCAMS["fake_kyc"]), scam_llm.llm_opinion("x"))["score"] == before


@pytest.mark.parametrize("answer", ["not json", "{}", '{"scam_likelihood": 7}', "[]"])
def test_unusable_llm_answer_is_ignored(monkeypatch, answer):
    reply(monkeypatch, answer)
    assert scam_llm.llm_opinion("hello") is None


def test_no_key_means_no_call_and_personal_data_is_masked(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(scam_llm, "_ask", lambda prompt: pytest.fail("called without a key"))
    assert scam_llm.llm_opinion("hello") is None
    masked = scam_llm.mask_personal_data("Call 98765 43210, pay asha@okaxis, a/c 123456789012, mail a.b@c.com")
    assert masked == "Call [NUMBER], pay [ID], a/c [NUMBER], mail [ID]"


@pytest.mark.parametrize("text, kind", [
    ("आपका बिजली कनेक्शन आज रात काट दिया जाएगा। तुरंत 9876501234 पर कॉल करें।", "utility_scam"),
    ("आपका KYC समाप्त हो गया है। खाता बंद होने से बचाने के लिए OTP बताएं।", "credential_theft"),
    ("आपने 25 लाख रुपये की लॉटरी जीती है। पैसे पाने के लिए 5000 रुपये फ़ीस जमा करें।", "prize_scam"),
    ("तुमचे खाते आज बंद होईल. लगेच तुमचा OTP सांगा.", "credential_theft"),
    ("aapka khata band ho jayega, turant OTP batao", "credential_theft"),
    ("Ho, verification sathi OTP share kara.", "credential_theft"),
    ("KYC ke liye apna OTP share karein", "credential_theft"),
    ("Apna UPI PIN enter karo", "credential_theft"),
    ("Tumcha OTP lagech pathava", "credential_theft"),
    ("jaldi se bata do apna OTP", "credential_theft"),
])
def test_untranslated_regional_scams_are_still_caught(text, kind):
    assert detect_scam(text, regional=True)["types"][0]["id"] == kind


@pytest.mark.parametrize("text", [
    "अपना OTP किसी को न बताएं।", "तुमचा OTP कोणालाही सांगू नका.", "रिफंड पाने के लिए कभी भी QR कोड स्कैन न करें।", "OTP kisi ko mat batao", "Mi OTP share karnar nahi.", "Main OTP share nahi karunga", "Tumcha OTP konalahi share karu naka",
    "Apna OTP kisi ke saath share na karein", "Kabhi bhi apna PIN share mat karo", "Kal shopping karo aur mujhe batao", "Pinky ko batao", "Aapka PIN code batao delivery ke liye",
    "कल सुबह 10 बजे मिलते हैं।",
])
def test_regional_warnings_are_not_flagged(text):
    assert detect_scam(text, regional=True)["types"] == []


def test_advice_not_to_tell_anyone_the_otp_is_not_secrecy():
    assert detect_scam("Do not tell anyone your OTP.")["signs"] == []


def test_marathi_chat_in_english_letters_shows_the_otp_step():
    chat = ("Sender: Sir, tumche bank account block honar aahe.\nUser: Pan mi KYC already kele aahe.\n"
            "Sender: Verification pending aahe. https://kyc-verification.invalid/update hi link open kara.\n"
            "User: OTP pan dyava lagel ka?\nSender: Ho, verification sathi OTP share kara.\nUser: Mi OTP share karnar nahi.")
    result = detect_scam(chat, regional=True)
    assert {"fake_kyc", "credential_theft"} <= {t["id"] for t in result["types"]}
    assert [(s["turn"], s["stage"]) for s in result["conversation"]] == [(1, "pretext"), (3, "action"), (5, "theft")]


def test_groq_request_uses_a_current_model_and_masked_text(monkeypatch):
    import sys
    from types import SimpleNamespace
    sent = {}

    def create(**kwargs):
        sent.update(kwargs)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content='{"scam_likelihood": 0.9, "types": ["fake_kyc"]}'))])

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    monkeypatch.setitem(sys.modules, "groq", SimpleNamespace(Groq=lambda **kwargs: client))
    monkeypatch.setenv("GROQ_API_KEY", "test")
    monkeypatch.delenv("GROQ_SCAM_MODEL", raising=False)
    assert scam_llm.llm_opinion("Call 98765 43210 for KYC")["types"] == ["fake_kyc"]
    assert sent["model"] == "openai/gpt-oss-20b" and "98765" not in sent["messages"][0]["content"]
