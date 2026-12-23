import os
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from pathlib import Path
from threading import Barrier
from time import sleep
from unittest.mock import Mock

import pytest

from layer2.rlim import RLIMService, indicxlit, language, mixed, translation
from layer2.rlim.schemas import LanguageDetection


def test_concurrent_first_requests_share_language_weights(monkeypatch, tmp_path):
    calls = []
    start = Barrier(4)
    model = Mock()
    model.predict.return_value = ([["__label__eng_Latn", "__label__hin_Latn"]], [[0.92, 0.05]])

    @lru_cache(maxsize=2)
    def load(path):
        calls.append(path)
        sleep(0.05)  # Let concurrent requests enter while the first miss is outstanding.
        return model

    monkeypatch.setattr(language, "_load_fasttext", load)
    service = RLIMService(tmp_path)

    def request(_):
        start.wait(timeout=5)
        return service.process("Monthly statement available").status

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(request, range(4))) == ["bypassed"] * 4
    assert calls == [tmp_path / "ftr.bin"]


def test_english_bypass_is_lazy_and_extracts_once(monkeypatch):
    loaders = []
    for module, name in [(language, "_load_fasttext"), (indicxlit, "_load_model"), (translation, "_load_model")]:
        loader = Mock(side_effect=AssertionError("unexpected model load"))
        monkeypatch.setattr(module, name, loader)
        loaders.append(loader)
    extract = Mock(wraps=mixed.extract_entities)
    monkeypatch.setattr(mixed, "extract_entities", extract)
    service = RLIMService()
    text = "  Never share your OTP. Please send ₹५०० to abc@upi.  "
    result = service.process(text)
    assert result.status == "bypassed"
    assert result.english_analysis_text == result.original_text == result.normalized_text == text
    assert result.transliterated_text is None
    assert [e.value for e in result.entities] == ["₹५००", "abc@upi"]
    extract.assert_called_once_with(text)
    for loader in loaders:
        loader.assert_not_called()


def test_identification_reused_only_within_request():
    identifier = Mock()
    identifier.identify.return_value = LanguageDetection(
        languages=["en"], scripts=["Latn"], status="identified"
    )
    service = RLIMService(identifier=identifier)
    for _ in range(2):
        result = service.process("Welcome home. Welcome home.")
        assert result.status == "bypassed"
    assert identifier.identify.call_count == 2


def test_native_only_skips_word_model_and_preserves_original_offsets():
    identifier, xl, translator = Mock(), Mock(), Mock()
    identifier.identify.return_value = LanguageDetection(languages=["hi"], scripts=["Deva"], status="identified")
    translator.translate.return_value = "Do not send ₹8794231000."
    service = RLIMService(identifier=identifier, transliterator=xl, translator=translator)
    text = "  ₹५०० मत भेजो।  "
    result = service.process(text)
    assert result.status == "success"
    assert result.transliterated_text is None
    assert result.english_analysis_text == "  Do not send ₹५००.  "
    assert result.entities[0].start == 2
    identifier.identify.assert_called_once_with("मत भेजो")
    xl.transliterate.assert_not_called()
    translator.translate.assert_called_once()


@pytest.mark.parametrize("text", ["", "\t ", "₹५००", "abc@upi", "1234567890"])
def test_insufficient_prose_skips_models(text):
    identifier = Mock()
    result = RLIMService(identifier=identifier).process(text)
    assert result.status == "ambiguous_language"
    assert result.original_text == text
    assert result.english_analysis_text is None
    identifier.identify.assert_not_called()


def test_failure_withholds_english_and_recovers_on_next_message():
    identifier = Mock()
    identifier.identify.side_effect = RuntimeError("internal model error")
    service = RLIMService(identifier=identifier)
    result = service.process("Never share your OTP. paise mat bhejo")
    assert result.status == "model_unavailable"
    assert result.english_analysis_text is None
    assert "internal model error" not in result.model_dump_json()
    assert service.process("Never share your OTP").status == "bypassed"


def test_entity_mismatch_withholds_translated_and_intermediate_text():
    identifier, xl, translator = Mock(), Mock(), Mock()
    identifier.identify.return_value = LanguageDetection(languages=["mr"], scripts=["Latn"], status="identified")
    xl.transliterate.return_value = "पाठवू"
    translator.translate.return_value = "Do not send ₹१००."
    service = RLIMService(identifier=identifier, transliterator=xl, translator=translator)
    result = service.process("₹५० pathvu naka")
    assert result.status == "entity_validation_failed"
    assert result.english_analysis_text is result.transliterated_text is None
    assert result.entities[0].value == "₹५०"


@pytest.mark.skipif(not os.getenv("RLIM_MIXED_MODELS"), reason="Requires local RLIM models")
def test_real_unified_service():
    service = RLIMService(Path(os.environ["RLIM_MIXED_MODELS"]))
    for text, status, expected in [
        ("Never share your OTP", "bypassed", "Never share your OTP"),
        ("कृपया ₹५०० मत भेजें।", "success", "Please do not send ₹५००."),
        ("कृपया ₹५०० पाठवू नका.", "success", "Please do not send ₹५००."),
        ("paise mat bhejo", "success", "Don't send money"),
        ("paise pathvu naka", "success", "Don't send money"),
        ("OTP share mat karo, पैसे पाठवू नका", "success", "Don't share the OTP, Don't send money"),
        ("share mat", "ambiguous_language", None),
    ]:
        result = service.process(text)
        assert result.status == status, (text, result)
        assert result.original_text == text
        assert result.english_analysis_text == expected
    for loader in (language._load_fasttext, indicxlit._load_model, translation._load_model):
        assert loader.cache_info().hits > 0
