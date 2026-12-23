"""Module 1 with RLIM: English is unchanged, regional text is translated, unresolved text is not guessed."""

from __future__ import annotations

import asyncio

import pytest

from layer2.module1.scripts.inference_pipeline import TextThreatAnalyzer, normalise_text
from layer2.shared import message_model
from layer2.shared.message_language import Interpretation, MessageView


class Fixed:
    def __init__(self, language):
        self.language = language

    async def interpret(self, text):
        return MessageView(self.language)


def run(monkeypatch, text, language):
    analyzer = TextThreatAnalyzer(device="cpu", interpreter=Fixed(language))
    seen = []
    monkeypatch.setattr(analyzer, "_run_finbert", lambda t: (seen.append(t), (0.3, "SAFE"))[1])
    return asyncio.run(analyzer.analyze_message(text)), seen


def test_english_is_scored_as_before(monkeypatch):
    text = "Pay   Rs 100 at https://example.com/a"
    result, seen = run(monkeypatch, text, Interpretation("bypassed", text))
    assert seen == [normalise_text(text, preserve_urls=True)]
    assert (result["analysis_status"], result["final_text_score"]) == ("complete", 0.3)


def test_translation_is_scored_and_original_links_are_checked(monkeypatch):
    result, seen = run(monkeypatch, "सत्यापित करें https://sebii.gov.in/kyc", Interpretation("success", "Verify it", translated=True))
    assert seen == ["Verify it"]
    assert result["url_analysis"]["is_url_threat"] and result["final_text_score"] == 0.95
    assert "Verify it" not in str(result["preprocessing"])


@pytest.mark.parametrize("link, score", [("", None), (" https://sebii.gov.in/kyc", 0.95)])
def test_unresolved_script_has_no_language_score_but_keeps_link_findings(monkeypatch, link, score):
    result, seen = run(monkeypatch, "பணம் பெற" + link, Interpretation("unsupported_language"))
    assert seen == []
    assert (result["analysis_status"], result["model_confidence"], result["final_text_score"]) == ("degraded", None, score)


def test_unresolved_latin_text_keeps_its_score_but_is_degraded(monkeypatch):
    result, seen = run(monkeypatch, "zoltan prakriya", Interpretation("model_unavailable"))
    assert seen and (result["analysis_status"], result["final_text_score"]) == ("degraded", 0.3)


def test_without_a_trained_model_the_rules_score_the_wording(monkeypatch):
    monkeypatch.setattr(message_model, "_load", lambda: None)
    text = "Share your OTP now or your account will be blocked"
    analyzer = TextThreatAnalyzer(device="cpu", interpreter=Fixed(Interpretation("bypassed", text)))
    assert analyzer._classifier is None and analyzer._model_used == "scam_rules"  # no public sentiment model
    result = asyncio.run(analyzer.analyze_message(text))
    assert result["analysis_status"] == "complete" and result["final_text_score"] >= 0.7
    assert result["scam_analysis"]["types"][0]["id"] == "credential_theft"
    assert "known scam patterns only" in result["model_notice"]


def test_translated_text_gets_scam_types():
    language = Interpretation("success", "Scan this QR to get a refund.", translated=True)
    analyzer = TextThreatAnalyzer(device="cpu", interpreter=Fixed(language))
    result = asyncio.run(analyzer.analyze_message("रिफंड पाने के लिए यह QR स्कैन करें"))
    assert [t["id"] for t in result["scam_analysis"]["types"]] == ["qr_payment_scam"]
