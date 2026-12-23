import os
from time import perf_counter
from unittest.mock import Mock

import pytest

from layer2.rlim import translation
from layer2.rlim.schemas import ProcessingStatus
from layer2.rlim.translation import IndicTrans2Translator, TranslationUnavailable, translate_native


@pytest.mark.parametrize(
    ("language", "message", "masked", "output", "expected"),
    [
        (
            "hi", "कृपया ₹५०० मत भेजें।", "कृपया ₹8794231000 मत भेजें।",
            "Please do not send ₹8794231000.", "Please do not send ₹५००.",
        ),
        (
            "mr", "abc@upi वर ₹५० पाठवू नका.", "rlim8794231000@example.com वर ₹8794231001 पाठवू नका.",
            "Don't send ₹8794231001 to rlim8794231000@example.com.", "Don't send ₹५० to abc@upi.",
        ),
        (
            "hi", "https://example.in/pay?a=1 पर क्लिक न करें।",
            "https://example.com/8794231000 पर क्लिक न करें।",
            "Do not click on https://example.com/8794231000.",
            "Do not click on https://example.in/pay?a=1 .",
        ),
        (
            "hi", "₹५० और ₹५० भेजें।", "₹8794231000 और ₹8794231001 भेजें।",
            "Send ₹8794231000 and ₹8794231001.", "Send ₹५० and ₹५०.",
        ),
    ],
)
def test_mock_translation_restores_exact_entities(language, message, masked, output, expected):
    translator = Mock()
    translator.translate.return_value = output
    result = translate_native(message, source_language=language, translator=translator)
    translator.translate.assert_called_once_with(masked, source_language=language)
    assert result.status == ProcessingStatus.SUCCESS
    assert result.english_analysis_text == expected
    assert result.original_text == result.normalized_text == message
    assert all(message[e.start:e.end] == e.value for e in result.entities)


@pytest.mark.parametrize(
    ("output", "status"),
    [
        ("Do not pay.", "entity_validation_failed"),
        ("Do not pay ₹8794231000 twice ₹8794231000.", "entity_validation_failed"),
        ("Do not pay ₹879423100O.", "entity_validation_failed"),
        ("Pay ₹8794231000.", "translation_failed"),
        ("₹8794231000 मत भेजें।", "translation_failed"),
        ("", "translation_failed"),
    ],
)
def test_unsafe_mock_output_is_withheld(output, status):
    translator = Mock()
    translator.translate.return_value = output
    result = translate_native("₹५० मत भेजें।", source_language="hi", translator=translator)
    assert result.status == status
    assert result.warnings
    assert result.english_analysis_text is None
    assert result.entities[0].value == "₹५०"


@pytest.mark.parametrize("source,output", [
    ("₹८० भेजें", "Send ₹8794231000 to Ravi."),
    ("₹८० भेजें", "Receive ₹8794231000."),
    ("₹८० भेजें", "Send ₹8794231000 from another account."),
    ("मुझे पैसे भेजें", "Send money to him."),
    ("आज पैसे मत भेजें", "Don't send money tomorrow."),
    ("भुगतान के बाद पैसे भेजें", "Send money before payment."),
    ("अभी पैसे मत भेजो", "Don't send money."),
    ("पैसे मत भेजें", "Do not send money without permission."),
    ("पैसे मत भेजें", "Send money and do not call."),
    ("अपना पासवर्ड मत बताएं", "Do not type your password."),
])
def test_risky_instruction_changes_withhold_output(source, output):
    translator = Mock()
    translator.translate.return_value = output
    result = translate_native(source, source_language="hi", translator=translator)
    assert result.status == "translation_failed"
    assert result.english_analysis_text is None
    assert result.warnings


@pytest.mark.parametrize("source,output", [
    ("₹९० से ₹८० भेजें", "Send ₹8794231001 from ₹8794231000."),
    ("a@upi और b@upi पर भेजें", "Send to rlim8794231001@example.com and rlim8794231000@example.com."),
    ("कोड १२३४५६ मत बताओ", "Do not reveal code १२३४५७."),
    ("रकम भेजें", "Send 800."),
])
def test_untrusted_numbers_and_reordered_entities(source, output):
    translator = Mock()
    translator.translate.return_value = output
    result = translate_native(source, source_language="hi", translator=translator)
    assert result.status == "entity_validation_failed"
    assert result.english_analysis_text is None


def test_preserved_timing_and_payee_across_natural_reordering():
    translator = Mock()
    translator.translate.return_value = "Do not transfer ₹8794231001 to rlim8794231000@example.com today."
    result = translate_native("payee@upi पर आज ₹१० मत भेजें", source_language="hi", translator=translator)
    assert result.english_analysis_text == "Do not transfer ₹१० to payee@upi today."


@pytest.mark.parametrize(
    ("error", "status"),
    [(TranslationUnavailable(), "model_unavailable"), (RuntimeError(), "translation_failed")],
)
def test_adapter_failures(monkeypatch, error, status):
    monkeypatch.setattr(translation, "_load_model", Mock(side_effect=error))
    result = translate_native("पैसे पाठवू नका", source_language="mr", translator=IndicTrans2Translator())
    assert result.status == status
    assert result.english_analysis_text is None


@pytest.mark.parametrize(
    ("language", "message", "status"),
    [
        ("gu", "પૈસા મોકલો", "unsupported_language"),
        ("hi", "Please पैसे भेजें", "ambiguous_language"),
        ("mr", "paise pathvu naka", "ambiguous_language"),
        ("mr", "₹५०", "ambiguous_language"),
    ],
)
def test_unroutable_input_skips_inference(language, message, status):
    translator = Mock()
    result = translate_native(message, source_language=language, translator=translator)
    assert result.status == status
    translator.translate.assert_not_called()


@pytest.mark.parametrize(("language", "tag"), [("hi", "hin_Deva"), ("mr", "mar_Deva")])
def test_mock_indictrans2_interface(monkeypatch, language, tag):
    torch, processor_type, tokenizer, model = Mock(), Mock(), Mock(), Mock()
    from contextlib import nullcontext

    torch.inference_mode.return_value = nullcontext()
    processor = processor_type.return_value
    processor.preprocess_batch.return_value = ["prepared"]
    tokenizer.return_value = {"input_ids": Mock(shape=(1, 8))}
    model.generate.return_value.shape = (1, 7)
    tokenizer.batch_decode.return_value = ["decoded"]
    processor.postprocess_batch.return_value = ["Do not pay."]
    monkeypatch.setattr(translation, "_load_model", lambda: (torch, processor_type, tokenizer, model))
    adapter = IndicTrans2Translator()
    assert adapter.translate("संदेश", source_language=language) == "Do not pay."
    processor.preprocess_batch.assert_called_once_with(["संदेश"], src_lang=tag, tgt_lang="eng_Latn")
    processor.postprocess_batch.assert_called_once_with(["decoded"], lang="eng_Latn")
    tokenizer.return_value["input_ids"].shape = (1, 257)
    with pytest.raises(ValueError, match="token limit"):
        adapter.translate("संदेश", source_language=language)
    model.generate.assert_called_once()


@pytest.mark.skipif(os.getenv("RLIM_TEST_INDIC_TRANS2") != "1", reason="Requires gated IndicTrans2 weights")
@pytest.mark.parametrize("language", ["hi", "mr"])
def test_real_cpu_translation(language):
    """Opt-in Linux smoke test. Run pytest with -s for latency and peak process RSS."""
    import resource

    adapter = IndicTrans2Translator()
    start = perf_counter()
    translation._load_model()
    print(f"Model lookup/load {perf_counter() - start:.2f}s")
    messages = {
        "hi": ("कृपया ₹५०० भेजें।", "कृपया ₹५०० मत भेजें।"),
        "mr": ("कृपया ₹५०० पाठवा.", "कृपया ₹५०० पाठवू नका."),
    }
    for negative, message in enumerate(messages[language]):
        start = perf_counter()
        result = translate_native(message, source_language=language, translator=adapter)
        elapsed = perf_counter() - start
        peak_mib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
        print(f"{language} {elapsed:.3f}s peak RSS {peak_mib:.1f} MiB {result.english_analysis_text}")
        assert result.status == ProcessingStatus.SUCCESS, result.warnings
        output = result.english_analysis_text.lower()
        assert output.count("₹५००") == 1
        assert any(verb in output for verb in ("send", "transfer", "pay"))
        assert bool(translation._ENGLISH_NEGATION.search(output)) == bool(negative)
