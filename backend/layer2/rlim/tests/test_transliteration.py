import os
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from layer2.rlim.indicxlit import IndicXlitTransliterator, TransliterationUnavailable
from layer2.rlim.schemas import LanguageDetection
from layer2.rlim.transliteration import transliterate_romanized


def identified(language):
    return LanguageDetection(status="identified", languages=[language], scripts=["Latn"])


@pytest.mark.parametrize(
    ("language", "message", "expected", "words"),
    [
        ("hi", "kripya paise mat bhejo", "कृपया पैसे मत भेजो", ["paise", "bhejo"]),
        ("mr", "mala paise pathvu naka", "मला पैसे पाठवू नका", ["paise", "pathvu"]),
        ("mr", "krupaya ₹५०० pathavu naka", "कृपया ₹५०० पाठवू नका", ["pathavu"]),
        ("hi", "paise paise nahi bhejo", "पैसे पैसे नहीं भेजो", ["paise", "bhejo"]),
        ("hi", "abhi paise mat dena", "अभी पैसे मत देना", ["paise"]),
        ("mr", "lagech paise pathvu naka", "लगेच पैसे पाठवू नका", ["paise", "pathvu"]),
    ],
)
def test_selective_words_and_negations(language, message, expected, words):
    model = Mock()
    vocabulary = {"paise": "पैसे", "bhejo": "भेजो", "pathvu": "पाठवू", "pathavu": "पाठवू"}
    model.transliterate.side_effect = lambda word, language: vocabulary[word]
    result = transliterate_romanized(message, detection=identified(language), transliterator=model)
    assert result.status == "success"
    assert result.transliterated_text == expected
    assert model.transliterate.call_args_list == [call(word, language=language) for word in words]


def test_financial_terminology_and_unknown_english_are_preserved():
    text = "Bank account, UPI PIN OTP KYC debit card password share karu naka!"
    model = Mock()
    model.transliterate.return_value = "करू"
    result = transliterate_romanized(text, detection=identified("mr"), transliterator=model)
    assert result.status == "partial"
    assert result.transliterated_text == text.replace("karu naka", "करू नका")
    model.transliterate.assert_called_once_with("karu", language="mr")


def test_entities_never_reach_word_model():
    text = "₹५० ₹५० +९१ ९८७६५ ४३२१० bhejo@upi https://example.in/paise?q=mat mat bhejo"
    model = Mock()
    model.transliterate.return_value = "भेजो"
    result = transliterate_romanized(text, detection=identified("hi"), transliterator=model)
    assert result.status == "success"
    assert result.original_text == text
    assert result.transliterated_text == text.removesuffix("mat bhejo") + "मत भेजो"
    assert len(result.entities) == 5
    assert all(text[e.start:e.end] == e.value for e in result.entities)
    model.transliterate.assert_called_once_with("bhejo", language="hi")


@pytest.mark.parametrize(
    ("message", "detection", "expected"),
    [
        ("Never share your OTP", identified("en"), "bypassed"),
        ("paise mat bhejo", LanguageDetection(), "ambiguous_language"),
        ("paise mat bhejo", LanguageDetection(status="model_unavailable"), "model_unavailable"),
        ("paise mat bhejo", LanguageDetection(status="mixed", languages=["en", "hi"]), "ambiguous_language"),
        ("paise mat bhejo", identified("nep"), "unsupported_language"),
        ("paise mat bhejo", identified("mr"), "ambiguous_language"),
        ("do mat", identified("hi"), "ambiguous_language"),
        ("Do not send money", identified("hi"), "ambiguous_language"),
        ("paise", identified("mr"), "ambiguous_language"),
        ("paise पाठवू naka", identified("mr"), "ambiguous_language"),
        ("₹५० abc@upi", identified("hi"), "ambiguous_language"),
    ],
)
def test_unroutable_and_english_input(message, detection, expected):
    model = Mock()
    result = transliterate_romanized(message, detection=detection, transliterator=model)
    model.transliterate.assert_not_called()
    assert result.status == expected
    assert result.transliterated_text == (message if expected == "bypassed" else None)


@pytest.mark.parametrize(
    ("response", "status"),
    [
        (TransliterationUnavailable(), "model_unavailable"),
        (RuntimeError(), "transliteration_failed"),
        ("", "transliteration_failed"),
        ("पैसे ₹१००", "transliteration_failed"),
        ("paise", "transliteration_failed"),
    ],
)
def test_failure_never_returns_partial_model_output(response, status):
    model = Mock()
    model.transliterate.side_effect = ["पैसे", response]
    result = transliterate_romanized(
        "paise mat bhejo", detection=identified("hi"), transliterator=model
    )
    assert result.status == status
    assert result.transliterated_text is None


def test_unavailable_artifacts(tmp_path):
    result = transliterate_romanized(
        "paise pathvu naka", detection=identified("mr"),
        transliterator=IndicXlitTransliterator(tmp_path),
    )
    assert result.status == "model_unavailable"


@pytest.mark.skipif(not os.getenv("RLIM_INDICXLIT_DIR"), reason="Requires local IndicXlit graphs")
@pytest.mark.parametrize(
    ("language", "text", "expected", "status"),
    [
        ("hi", "paise mat bhejo", "पैसे मत भेजो", "success"),
        ("mr", "paise pathvu naka", "पैसे पाठवू नका", "success"),
        ("mr", "abc@upi var ₹५०० pathavu naka", "abc@upi वर ₹५०० पाठवू नका", "success"),
        ("hi", "apna OTP kisi ko mat batao", "अपना OTP किसी को मत बताओ", "partial"),
        ("mr", "UPI PIN share karu naka", "UPI PIN share करू नका", "partial"),
    ],
)
def test_real_indicxlit(language, text, expected, status):
    model = IndicXlitTransliterator(Path(os.environ["RLIM_INDICXLIT_DIR"]))
    result = transliterate_romanized(text, detection=identified(language), transliterator=model)
    assert result.status == status
    assert result.transliterated_text == expected
