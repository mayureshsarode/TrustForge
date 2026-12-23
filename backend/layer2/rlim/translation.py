"""Native-script translation for an already identified Hindi or Marathi input."""

from __future__ import annotations

import re
from collections import Counter
from functools import lru_cache
from threading import Lock
from unicodedata import normalize

from .entities import EntityValidationError, ProtectedText, protect_entities
from .interfaces import Translator
from .language import detect_scripts
from .schemas import LanguageDetection, LanguageStatus, PreprocessingResult, ProcessingStatus


_MODEL = "ai4bharat/indictrans2-indic-en-dist-200M"
_REVISION = "d66a2122ad6d28184f3dc3797b652bd80ae3f65f"
_SOURCE_TAGS = {"hi": "hin_Deva", "mr": "mar_Deva"}
_TARGET = "eng_Latn"
_TOKEN_LIMIT = 256
_NEGATION = re.compile(
    r"(?<![\w\u0900-\u097f])(?:मत|नहीं|नही|ना|न|नका|नको|नाही)(?![\w\u0900-\u097f])"
)
_ENGLISH_NEGATION = re.compile(r"\b(?:not|never|no|cannot|don't|avoid|without)\b|n['’]t\b", re.I)
_PLACEHOLDER = re.compile(r"\[\[RLIM_[0-9]+_[0-9]+\]\]")
_LOAD_LOCK = Lock()

# Compare a few high-impact concepts in the clause, excluding protected identifiers.
# A mismatch withholds the translation. These checks cannot prove equivalence.
_TIME_CUES = (
    ({"अभी", "तुरंत", "तुरन्त", "आत्ता", "लगेच", "तात्काळ"},
     r"\b(?:now|immediately|instantly|at once|right away|straight away)\b"),
    ({"आज"}, r"\btoday\b"),
    ({"उद्या"}, r"\btomorrow\b"),
    ({"कल"}, r"\b(?:tomorrow|yesterday)\b"),
    ({"काल"}, r"\byesterday\b"),
    ({"पहले", "आधी", "पूर्वी"}, r"\b(?:before|earlier|first|ago|previously)\b"),
    ({"बाद", "नंतर"}, r"\b(?:after|later|afterwards)\b"),
)
_SEND = re.compile(r"\b(?:send|sending|sent|pay|paying|paid|transfer|transferred|transferring)\b", re.I)
_RECEIVE = re.compile(r"\b(?:receive[ds]?|receiving|credited|get|got)\b", re.I)
_NAMED_DESTINATION = re.compile(r"\b(?:to|for)\s+[A-Z][a-z]+\b")


def _meaning_warning(source: str, output: str) -> str | None:
    words = set(re.findall(r"[\u0900-\u0963]+", source))
    negatives = len(_NEGATION.findall(source))
    if negatives != len(_ENGLISH_NEGATION.findall(output)) or negatives > 1:
        return "Possible change in negation."
    if negatives and re.search(r"\b(?:and|or|but|then)\b", output, re.I):
        return "Negation across coordinated instructions requires review."
    for cues, pattern in _TIME_CUES:
        if words & cues and not re.search(pattern, output, re.I):
            return "Possible change in timing."

    # Disclosing a credential and entering it locally are different instructions.
    disclosure = any(word.startswith(("बता", "सांग")) for word in words)
    if disclosure and re.search(r"\b(?:enter|type|input|key in)\b", output, re.I):
        return "Possible change from disclosure to data entry."

    sending = any(word.startswith(("भेज", "पाठव")) for word in words)
    if sending and (not _SEND.search(output) or _RECEIVE.search(output)):
        return "Possible change in transfer direction."
    if _SEND.search(output):
        if _NAMED_DESTINATION.search(output):
            return "Cannot verify a named payment destination."
        if re.search(r"\b(?:from|instead of)\b", output, re.I) and sending:
            return "Cannot verify transfer participants."
        if words & {"मुझे", "मला"} and not re.search(r"\bme\b", output, re.I):
            return "Possible change in recipient."
    return None


class TranslationUnavailable(RuntimeError):
    """The optional translation runtime or checkpoint could not be loaded."""


def _translation_input(protected: ProtectedText) -> tuple[str, dict[str, str]]:
    """Use distinct surrogates that IndicTransToolkit recognizes as entities.

    A recipient and a currency value need different cues for word reordering.
    Keep the original occurrence placeholders for final strict validation.
    """
    replacements = {}

    def encode(match: re.Match[str]) -> str:
        index = len(replacements)
        entity = protected.entities[index]
        number = str(8794231000 + index)
        if entity.kind in {"upi_id", "email"}:
            surrogate = f"rlim{number}@example.com"
        elif entity.kind == "url":
            surrogate = f"https://example.com/{number}"
        elif entity.kind == "amount" and "₹" in entity.value:
            surrogate = f"₹{number}"
        else:
            surrogate = number
        replacements[surrogate] = match.group()
        return surrogate

    pattern = re.escape(protected._prefix) + r"[0-9]+\]\]"
    return re.sub(pattern, encode, protected.text), replacements


@lru_cache(maxsize=1)
def _load_model():
    try:
        import torch
        from IndicTransToolkit.processor import IndicProcessor
        from transformers import AutoModelForSeq2SeqLM, AutoTokenizer

        options = {"revision": _REVISION, "trust_remote_code": True}
        tokenizer = AutoTokenizer.from_pretrained(_MODEL, **options)
        model = AutoModelForSeq2SeqLM.from_pretrained(_MODEL, **options)
        return torch, IndicProcessor, tokenizer, model.float().cpu().eval()
    except Exception as error:
        raise TranslationUnavailable("IndicTrans2 runtime or checkpoint unavailable") from error


class IndicTrans2Translator:
    """CPU adapter. Each call owns its processor's entity replacement state."""

    def translate(self, text: str, *, source_language: str) -> str:
        source = _SOURCE_TAGS[source_language]
        # Concurrent cache misses can otherwise load several copies of the weights.
        with _LOAD_LOCK:
            torch, processor_type, tokenizer, model = _load_model()
        processor = processor_type(inference=True)
        batch = processor.preprocess_batch([text], src_lang=source, tgt_lang=_TARGET)
        inputs = tokenizer(batch, truncation=False, return_tensors="pt", return_attention_mask=True)
        if inputs["input_ids"].shape[-1] > _TOKEN_LIMIT:
            raise ValueError("Source exceeds the translation token limit")
        with torch.inference_mode():
            # The pinned decoder expects legacy tuples and indexes an empty
            # Transformers DynamicCache before the first decoding step.
            tokens = model.generate(
                **inputs, max_length=_TOKEN_LIMIT, num_beams=5, do_sample=False, use_cache=False
            )
        if tokens.shape[-1] >= _TOKEN_LIMIT:
            raise ValueError("Translation reached the generation limit")
        decoded = tokenizer.batch_decode(tokens, skip_special_tokens=True)
        return processor.postprocess_batch(decoded, lang=_TARGET)[0]


def translate_native(
    text: str, *, source_language: str, translator: Translator,
    english_terms: frozenset[str] = frozenset(),
) -> PreprocessingResult:
    """Translate one native-language message. Withhold English text on failure."""
    return _translate_protected(text, protect_entities(text), source_language, translator, english_terms)


def _translate_protected(
    text: str, protected: ProtectedText, source_language: str, translator: Translator,
    english_terms: frozenset[str],
) -> PreprocessingResult:
    source = normalize("NFC", protected.text)
    source_prose = _PLACEHOLDER.sub(" ", source)
    scripts = detect_scripts(source_prose)
    terms = Counter(re.findall(r"[a-zA-Z]+", source_prose))
    mixed = set(scripts) == {"Deva", "Latn"} and all(
        word.lower() in english_terms for word in terms
    ) and bool(terms)
    detection = LanguageDetection(languages=[source_language], scripts=scripts)
    normalized = None

    def result(status: ProcessingStatus, warning: str = "", english: str | None = None):
        return PreprocessingResult(
            original_text=text,
            normalized_text=normalized,
            entities=list(protected.entities),
            detection=detection,
            status=status,
            english_analysis_text=english,
            warnings=[warning] if warning else [],
        )

    if source_language not in _SOURCE_TAGS:
        detection.status = LanguageStatus.UNSUPPORTED
        return result(ProcessingStatus.UNSUPPORTED_LANGUAGE)
    if scripts != ["Deva"] and not mixed:
        if len(scripts) > 1:
            detection.status = LanguageStatus.MIXED
        return result(
            ProcessingStatus.AMBIGUOUS_LANGUAGE,
            "Expected a single native-script input after entity protection.",
        )

    detection.status = LanguageStatus.MIXED if mixed else LanguageStatus.IDENTIFIED
    if mixed:
        detection.languages.append("en")
    try:
        normalized = text if source == protected.text else protected.restore(source)
        model_input, replacements = _translation_input(protected)
        translated = translator.translate(normalize("NFC", model_input), source_language=source_language)
    except TranslationUnavailable:
        return result(ProcessingStatus.MODEL_UNAVAILABLE, "IndicTrans2 runtime or checkpoint unavailable.")
    except EntityValidationError:
        return result(ProcessingStatus.ENTITY_VALIDATION_FAILED, "Normalization changed an entity.")
    except Exception:
        return result(ProcessingStatus.TRANSLATION_FAILED, "Translation inference failed.")

    if not isinstance(translated, str) or not translated.strip():
        return result(ProcessingStatus.TRANSLATION_FAILED, "Empty translation.")
    for entity, (surrogate, token) in zip(protected.entities, replacements.items(), strict=True):
        if translated.count(surrogate) != 1:
            return result(ProcessingStatus.ENTITY_VALIDATION_FAILED, "Translation changed an entity marker.")
        before, after = translated.split(surrogate)
        if entity.kind == "url" and re.match(r"[.,;:!?](?:\s|$)", after):
            # A sentence stop immediately after a URL can change its path or query.
            after = " " + after
        translated = before + token + after
    try:
        restored, output_entities = protected.restore_with_occurrences(translated)
    except EntityValidationError:
        return result(ProcessingStatus.ENTITY_VALIDATION_FAILED, "Protected entities failed validation.")
    # Amount and recipient may naturally exchange positions between languages.
    # Reordering distinct amounts or payees can silently change their associations.
    for kind in {entity.kind for entity in protected.entities}:
        original_values = [entity.value for entity in protected.entities if entity.kind == kind]
        if original_values != [entity.value for entity in output_entities if entity.kind == kind]:
            return result(ProcessingStatus.ENTITY_VALIDATION_FAILED, "Entity order changed within a category.")
    prose = _PLACEHOLDER.sub(" ", translated)
    if re.findall(r"\d+", source_prose) != re.findall(r"\d+", prose):
        return result(ProcessingStatus.ENTITY_VALIDATION_FAILED, "Unprotected digits changed.")
    if detect_scripts(prose) != ["Latn"]:
        return result(ProcessingStatus.TRANSLATION_FAILED, "Unexpected translation script.")
    warning = _meaning_warning(source_prose, prose)
    if warning:
        return result(ProcessingStatus.TRANSLATION_FAILED, warning)
    if mixed:
        output_words = Counter(re.findall(r"[a-zA-Z]+", prose))
        if any(output_words[word] != count for word, count in terms.items()):
            return result(ProcessingStatus.TRANSLATION_FAILED, "English terminology changed.")
    return result(ProcessingStatus.SUCCESS, english=restored)
