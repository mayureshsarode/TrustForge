from pathlib import Path

import pytest

from layer2.rlim import language
from layer2.rlim.schemas import LanguageStatus


@pytest.mark.parametrize(
    ("text", "scripts"),
    [
        ("नमस्ते", ["Deva"]),
        ("café आणि inbox", ["Latn", "Deva"]),
        ("द्या then pay", ["Deva", "Latn"]),
        ("₹१२३ +44 😃", []),
        ("தமிழ்", ["Zzzz"]),
    ],
)
def test_unicode_scripts_without_models(text, scripts):
    assert language.detect_scripts(text) == scripts


class StubFastText:
    """Test double for FastText's batched top-two predictions."""

    def __init__(self, predictions):
        self.predictions = predictions
        self.inputs = []

    def predict(self, texts, *, k):
        assert k == 2 and isinstance(texts, list)
        self.inputs.extend(texts)
        labels = [self.predictions[text][0] for text in texts]
        scores = [self.predictions[text][1] for text in texts]
        return labels, scores


def make_identifier(monkeypatch, *, native=None, roman=None):
    models = {}
    if native is not None:
        models[Path("native.bin")] = StubFastText(native)
    if roman is not None:
        models[Path("roman.bin")] = StubFastText(roman)
    monkeypatch.setattr(language, "_load_fasttext", models.__getitem__)
    detector = language.IndicLIDIdentifier(
        native_model=Path("native.bin") if native is not None else None,
        roman_model=Path("roman.bin") if roman is not None else None,
    )
    return detector, models


def prediction(first, second, scores=(0.85, 0.10)):
    return ([f"__label__{first}", f"__label__{second}"], scores)


@pytest.mark.parametrize(
    ("message", "artifact", "first", "second", "expected_language", "script"),
    [
        ("पैसे मत भेजो", "native", "hin_Deva", "mar_Deva", "hi", "Deva"),
        ("पैसे पाठवू नका", "native", "mar_Deva", "hin_Deva", "mr", "Deva"),
        ("Do not pay", "roman", "eng_Latn", "hin_Latn", "en", "Latn"),
        ("paise mat bhejo", "roman", "hin_Latn", "eng_Latn", "hi", "Latn"),
        ("paise pathvu naka", "roman", "mar_Latn", "hin_Latn", "mr", "Latn"),
    ],
)
def test_mocked_indiclid_distinguishes_languages_sharing_a_script(
    monkeypatch, message, artifact, first, second, expected_language, script
):
    detector, models = make_identifier(
        monkeypatch, **{artifact: {message: prediction(first, second)}}
    )
    result = detector.identify(message)
    assert result.status == LanguageStatus.IDENTIFIED
    assert result.languages == [expected_language]
    assert result.scripts == [script]
    assert models[Path(f"{artifact}.bin")].inputs == [message]


def test_mixed_scripts_ignore_entities_and_use_both_models(monkeypatch):
    detector, models = make_identifier(
        monkeypatch,
        native={"पैसे पाठवू नका": prediction("mar_Deva", "hin_Deva")},
        roman={"Do not transfer": prediction("eng_Latn", "mar_Latn")},
    )
    result = detector.identify("पैसे पाठवू नका ₹५०; Do not transfer to@okaxis https://उदाहरण.in")
    assert result.status == LanguageStatus.MIXED
    assert set(result.languages) == {"en", "mr"}
    assert result.scripts == ["Deva", "Latn"]
    assert models[Path("native.bin")].inputs == ["पैसे पाठवू नका"]
    assert models[Path("roman.bin")].inputs == ["Do not transfer"]


def test_all_latin_code_mixing_within_one_clause(monkeypatch):
    text = "please verify the account paise mat bhejo dost"
    english = prediction("eng_Latn", "hin_Latn")
    hindi = prediction("hin_Latn", "eng_Latn")
    detector, _ = make_identifier(
        monkeypatch,
        roman={
            text: english,
            "please verify the account": english,
            "the account paise mat": prediction("eng_Latn", "hin_Latn", (0.55, 0.40)),
            "paise mat bhejo dost": hindi,
        },
    )
    result = detector.identify(text)
    assert result.status == LanguageStatus.MIXED
    assert set(result.languages) == {"en", "hi", "und"}
    assert result.scripts == ["Latn"]


@pytest.mark.parametrize(
    ("first", "second", "scores"),
    [
        ("hin_Latn", "mar_Latn", (0.58, 0.30)),
        ("mar_Latn", "hin_Latn", (0.62, 0.50)),
        ("mar_Latn", "hin_Latn", (1.00005, 1.00005)),
        ("hin_Deva", "hin_Latn", (0.95, 0.03)),
        ("other", "eng_Latn", (0.92, 0.05)),
    ],
)
def test_uncertain_or_inconsistent_mocked_predictions_abstain(monkeypatch, first, second, scores):
    detector, _ = make_identifier(
        monkeypatch, roman={"asa nako": prediction(first, second, scores)}
    )
    result = detector.identify("asa nako")
    assert result.status == LanguageStatus.AMBIGUOUS
    assert result.languages == ["und"]
    assert result.scripts == ["Latn"]


@pytest.mark.parametrize("message", ["", "हो", "ok", "₹५० and@okaxis"])
def test_insufficient_input_is_ambiguous_without_model(message):
    result = language.IndicLIDIdentifier().identify(message)
    assert result.status == LanguageStatus.AMBIGUOUS
    assert result.languages == ["und"]


@pytest.mark.parametrize(
    ("text", "scripts"),
    [("पैसे पाठवू नका", ["Deva"]), ("Please verify", ["Latn"])],
)
def test_unconfigured_models_report_unavailable(text, scripts):
    result = language.IndicLIDIdentifier().identify(text)
    assert result.status == LanguageStatus.MODEL_UNAVAILABLE
    assert result.languages == ["und"]
    assert result.scripts == scripts
    assert result.warnings


def test_model_load_failure_reports_unavailable():
    result = language.IndicLIDIdentifier(roman_model=Path("missing.bin")).identify("Please verify")
    assert result.status == LanguageStatus.MODEL_UNAVAILABLE


def test_excluded_language_in_supported_script_is_unsupported(monkeypatch):
    detector, _ = make_identifier(
        monkeypatch, native={"पैसा नपठाउनुहोस्": prediction("nep_Deva", "hin_Deva")}
    )
    result = detector.identify("पैसा नपठाउनुहोस्")
    assert result.status == LanguageStatus.UNSUPPORTED
    assert result.languages == ["nep"]
    assert result.scripts == ["Deva"]


def test_other_script_is_unsupported():
    result = language.IndicLIDIdentifier().identify("பணம் அனுப்ப வேண்டாம்")
    assert result.status == LanguageStatus.UNSUPPORTED
    assert result.languages == ["und"]


def test_mixed_scripts_with_an_unavailable_model_keep_partial_language_evidence(monkeypatch):
    detector, _ = make_identifier(
        monkeypatch, roman={"Do not pay": prediction("eng_Latn", "hin_Latn")}
    )
    result = detector.identify("Do not pay पैसे पाठवू नका")
    assert result.status == LanguageStatus.MIXED
    assert set(result.languages) == {"en", "und"}
    assert result.warnings
