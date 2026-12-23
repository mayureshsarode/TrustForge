import csv
from pathlib import Path

import pytest

from layer2.shared import message_model
from layer2.shared.scam_detector import detect_scam

MESSAGES = Path(__file__).resolve().parents[3] / "evaluation"


def _checked(text):
    return {**detect_scam(text), "checked_by": ["rules"]}


def test_sources_look_the_same_to_the_model():
    assert message_model.normalise("Pay Rs.4,999 at https://a.top/x") == message_model.normalise("pay rs <NUMBER> at <URL>")


def test_missing_model_changes_nothing(monkeypatch):
    monkeypatch.setattr(message_model, "_load", lambda: None)
    result = message_model.add_model_opinion(_checked("Click http://a.top now to verify your parcel"), "Click http://a.top now to verify your parcel")
    assert result["checked_by"] == ["rules"] and result["score"] == detect_scam("Click http://a.top now to verify your parcel")["score"]


def test_model_raises_but_never_lowers(monkeypatch):
    plain, scam = "Kindly see http://a.top for all of the details", "Share your OTP now or your account will be blocked"
    monkeypatch.setattr(message_model, "_load", lambda: {"alert_threshold": 0.8})
    monkeypatch.setattr(message_model, "model_score", lambda text: 0.99)
    assert message_model.add_model_opinion(_checked(plain), plain)["score"] == message_model.MODEL_SCORE
    monkeypatch.setattr(message_model, "model_score", lambda text: 0.0)
    assert message_model.add_model_opinion(_checked(scam), scam)["score"] == detect_scam(scam)["score"]


@pytest.mark.parametrize("text", ["Your SIP of Rs 2,000 was processed today.", "Digital arrest is fake. Report fraud to 1930, never pay."])
def test_model_alone_does_not_flag_notices_or_advice(monkeypatch, text):
    monkeypatch.setattr(message_model, "model_score", lambda _: 0.99)
    assert message_model.add_model_opinion(_checked(text), text)["types"] == []


@pytest.mark.parametrize("version", ["messages_v1", "messages_v2"])
def test_rules_raise_no_false_alarm_on_our_genuine_messages(version):
    with open(MESSAGES / f"{version}.tsv", encoding="utf-8") as file:
        rows = [r for r in csv.DictReader(file, delimiter="\t", quoting=csv.QUOTE_NONE) if r["label"] == "genuine"]
    assert [r["text"] for r in rows if detect_scam(r["text"], regional=True)["types"]] == []
