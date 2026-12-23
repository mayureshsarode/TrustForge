import os
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from layer2.rlim.indicxlit import IndicXlitTransliterator
from layer2.rlim.language import IndicLIDIdentifier
from layer2.rlim.mixed import process_mixed
from layer2.rlim.schemas import LanguageDetection
from layer2.rlim.translation import IndicTrans2Translator, TranslationUnavailable


@pytest.fixture
def adapters():
    identifier = Mock()
    identifier.identify.return_value = LanguageDetection(status="ambiguous", languages=["und"])
    words = {
        "karo": "करो", "karu": "करू", "paise": "पैसे", "bhejo": "भेजो",
        "pathvu": "पाठवू", "var": "वर", "apna": "अपना", "kisi": "किसी",
        "ko": "को", "batao": "बताओ",
    }
    transliterator = Mock()
    transliterator.transliterate.side_effect = lambda word, language: words[word]
    return dict(identifier=identifier, transliterator=transliterator, translator=Mock())


def test_three_languages_and_distinct_clause_polarities(adapters):
    adapters["translator"].translate.side_effect = ["Send money.", "Do not send money."]
    text = "Never share your OTP. paise bhejo, paise pathvu naka!"
    result = process_mixed(text, **adapters)
    assert result.status == "success"
    assert result.detection.status == "mixed"
    assert result.detection.scripts == ["Latn"]
    assert result.detection.languages == ["en", "hi", "mr"]
    assert result.english_analysis_text == "Never share your OTP. Send money, Do not send money!"
    assert adapters["translator"].translate.call_args_list == [
        call("पैसे भेजो", source_language="hi"),
        call("पैसे पाठवू नका", source_language="mr"),
    ]


def test_script_switch_inside_one_instruction_keeps_context(adapters):
    adapters["translator"].translate.return_value = "Do not tell anyone your OTP."
    result = process_mixed("apna OTP kisi ko मत बताओ", **adapters)
    assert result.status == "success"
    assert result.detection.scripts == ["Latn", "Deva"]
    assert result.transliterated_text == "अपना OTP किसी को मत बताओ"
    adapters["translator"].translate.assert_called_once_with(
        "अपना OTP किसी को मत बताओ", source_language="hi"
    )


def test_identifiers_do_not_split_clauses_or_change_offsets(adapters):
    text = "Do not click https://example.in/pay?x=1.2 ; abc@upi var ₹५०.२५ pathvu naka"
    adapters["translator"].translate.return_value = "Do not send ₹8794231001 to rlim8794231000@example.com."
    result = process_mixed(text, **adapters)
    assert result.english_analysis_text == (
        "Do not click https://example.in/pay?x=1.2 ; Do not send ₹५०.२५ to abc@upi."
    )
    assert len(result.entities) == 3
    assert all(text[e.start:e.end] == e.value for e in result.entities)
    assert adapters["identifier"].identify.call_count == 2


@pytest.mark.parametrize("text", [
    "share mat", "paise", "OTP share karu naka paise mat bhejo",
    "OTP share करू नका मत भेजो", "unknown paise mat bhejo",
    "OTP share mat nahi karo", "Do not send money. share mat",
])
def test_ambiguous_context_never_yields_an_english_fragment(text, adapters):
    result = process_mixed(text, **adapters)
    assert result.status == "ambiguous_language"
    assert result.english_analysis_text is None
    assert result.original_text == text
    adapters["translator"].translate.assert_not_called()


@pytest.mark.parametrize("output", [
    "Share your UPI PIN.", "Do not share your PIN.", "Do not share your UPI PIN PIN.",
])
def test_missing_negation_or_changed_terms_withhold_translation(output, adapters):
    adapters["translator"].translate.return_value = output
    result = process_mixed("UPI PIN share karu naka", **adapters)
    assert result.status == "translation_failed"
    assert result.english_analysis_text is None


def test_added_negation_is_rejected(adapters):
    adapters["translator"].translate.return_value = "Do not send money."
    assert process_mixed("paise bhejo", **adapters).status == "translation_failed"


def test_credential_disclosure_must_not_become_entry(adapters):
    adapters["translator"].translate.return_value = "Enter your OTP."
    result = process_mixed("तुमचा OTP सांगा", **adapters)
    assert result.status == "translation_failed"
    assert result.english_analysis_text is None
    assert "disclosure" in result.warnings[-1]


def test_english_bypass_and_literal_terms(adapters):
    text = "Never share your UPI PIN. Please verify your account."
    result = process_mixed(text, **adapters)
    assert result.status == "bypassed"
    assert result.english_analysis_text == text
    adapters["transliterator"].transliterate.assert_not_called()
    adapters["translator"].translate.assert_not_called()


def test_clause_failure_withholds_otherwise_valid_text(adapters):
    adapters["translator"].translate.side_effect = TranslationUnavailable()
    result = process_mixed("Never share your OTP. पैसे पाठवू नका", **adapters)
    assert result.status == "model_unavailable"
    assert result.english_analysis_text is None


def test_model_unavailable_is_not_overridden_by_vocabulary(adapters):
    adapters["identifier"].identify.return_value = LanguageDetection(status="model_unavailable")
    result = process_mixed("OTP share mat karo", **adapters)
    assert result.status == "model_unavailable"
    assert result.english_analysis_text is None
    adapters["translator"].translate.assert_not_called()


def test_out_of_scope_script_cannot_be_treated_as_english(adapters):
    result = process_mixed("Never share your OTP. பணம் அனுப்ப வேண்டாம்", **adapters)
    assert result.status == "unsupported_language"
    assert result.english_analysis_text is None


def test_changed_payment_values_fail_closed(adapters):
    adapters["translator"].translate.return_value = "Send ₹1000."
    result = process_mixed("Please verify your account. ₹५० paise bhejo", **adapters)
    assert result.status == "entity_validation_failed"
    assert result.english_analysis_text is None


@pytest.mark.skipif(
    not os.getenv("RLIM_MIXED_MODELS"), reason="Requires IndicLID, IndicXlit and IndicTrans2"
)
@pytest.mark.parametrize(
    ("text", "languages", "expected"),
    [
        ("OTP share mat karo", {"en", "hi"}, "Don't share the OTP."),
        ("UPI PIN share karu naka", {"en", "mr"}, "Don't share the UPI PIN."),
        ("तुमचा OTP कोणालाही सांगू नका", {"en", "mr"}, "Don't tell anyone your OTP."),
        ("OTP kisi ko मत बताओ", {"en", "hi"}, "Don't tell anyone the OTP."),
        ("Never share your OTP. abc@upi var ₹५०० pathavu naka", {"en", "mr"},
         "Never share your OTP. Do not send ₹५०० to abc@upi"),
        ("OTP share mat karo, पैसे पाठवू नका", {"en", "hi", "mr"},
         "Don't share the OTP, Don't send money"),
        ("Never share your OTP. paise mat bhejo, paise pathvu naka", {"en", "hi", "mr"},
         "Never share your OTP. Don't send money, Don't send money"),
        ("share mat", {"und"}, None),
    ],
)
def test_real_automatic_routing(text, languages, expected):
    root = Path(os.environ["RLIM_MIXED_MODELS"])
    result = process_mixed(
        text,
        identifier=IndicLIDIdentifier(native_model=root / "ftn.bin", roman_model=root / "ftr.bin"),
        transliterator=IndicXlitTransliterator(root / "indicxlit"),
        translator=IndicTrans2Translator(),
    )
    assert set(result.detection.languages) == languages
    assert result.english_analysis_text == expected
    assert result.status == ("ambiguous_language" if expected is None else "success")
