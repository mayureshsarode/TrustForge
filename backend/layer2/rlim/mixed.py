"""Clause-level routing for financial messages with more than one language."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from unicodedata import normalize

from .entities import extract_entities, protect_occurrences
from .interfaces import LanguageIdentifier, Translator, Transliterator
from .language import detect_scripts
from .schemas import EntityOccurrence, LanguageDetection, LanguageStatus, PreprocessingResult, ProcessingStatus
from .translation import _NEGATION, _translate_protected
from .transliteration import _convert_words, romanized_languages


_BREAK = re.compile(r"[.!?;।॥,\r\n]+")
_LATIN = re.compile(r"[A-Za-z]+")
_DEVANAGARI = re.compile(r"[\u0900-\u0963]+")
_TERMS = frozenset(
    "otp pin upi kyc atm cvv ifsc bank account password passcode card credit debit "
    "link payment transfer share click send verify code login details balance loan "
    "refund app net banking qr scan online cash money request transaction".split()
)
_ENGLISH_CONTEXT = {"do", "not", "never", "please", "your", "the", "to", "anyone"}
_NATIVE_CUES = {
    "hi": frozenset("मत भेजो भेजें भेजना बताओ करें करो खोलें नहीं अपना किसी आपका चाहिए".split()),
    "mr": frozenset("नका नको नाही पाठवा पाठवू सांगू सांगा करू करा तुमचा तुमची कोणालाही".split()),
}


def _mask_entities(text: str, entities: list[EntityOccurrence] | tuple[EntityOccurrence, ...]) -> str:
    """Keep original offsets for slicing and hide punctuation inside identifiers."""
    chars = list(text)
    for entity in entities:
        chars[entity.start:entity.end] = " " * (entity.end - entity.start)
    return "".join(chars)


def _parts(masked: str):
    start = 0
    for match in _BREAK.finditer(masked):
        yield start, match.start(), match.group()
        start = match.end()
    yield start, len(masked), ""


def _clear_english(words: set[str]) -> bool:
    return (
        words <= _TERMS | _ENGLISH_CONTEXT
        and bool(words & {"not", "never", "please", "your"})
        and bool(words & _TERMS)
    )


def _route(prose: str, prediction: LanguageDetection) -> str:
    """Use local verb evidence for short messages where IndicLID often disagrees."""
    if prediction.status == LanguageStatus.MODEL_UNAVAILABLE:
        return "und"
    scripts = detect_scripts(prose)
    if "Zzzz" in scripts:
        return "unsupported"
    words = {word.lower() for word in _LATIN.findall(prose)}
    native = set(_DEVANAGARI.findall(prose))
    cues = romanized_languages(words)
    cues.update(lang for lang, vocabulary in _NATIVE_CUES.items() if native & vocabulary)
    if len(cues) > 1 or (not native and words & {"mat", "naka", "nahi", "nahin"} and not cues):
        return "und"
    if cues:
        return next(iter(cues))
    if scripts == ["Latn"] and _clear_english(words):
        return "en"
    if prediction.status == LanguageStatus.IDENTIFIED and len(prediction.languages) == 1:
        label = prediction.languages[0]
        if label == "en" and scripts == ["Latn"]:
            return "en"
        if native and label in _NATIVE_CUES:
            return label
    if prediction.status == LanguageStatus.UNSUPPORTED:
        return "unsupported"
    return "und"


def process_mixed(
    text: str, *, identifier: LanguageIdentifier,
    transliterator: Transliterator, translator: Translator,
) -> PreprocessingResult:
    """Preserve clause order. Withhold the entire English view if a clause is unresolved."""
    return _process_clauses(text, identifier.identify, transliterator, translator)


def _process_clauses(
    text: str, identify: Callable[[str], LanguageDetection],
    transliterator: Transliterator, translator: Translator,
) -> PreprocessingResult:
    entities = extract_entities(text)
    masked = _mask_entities(text, entities)
    scripts = detect_scripts(masked)
    languages: dict[str, None] = {}
    warnings = []
    intermediate = []
    english = []
    failure = None
    changed = False
    entity_index = 0
    transliterated = False
    for start, end, separator in _parts(masked):
        raw = text[start:end]
        clause = raw.strip()
        prose = masked[start:end].strip()
        first = entity_index
        while entity_index < len(entities) and entities[entity_index].start < end:
            entity_index += 1
        clause_scripts = detect_scripts(prose)
        if not clause_scripts:
            intermediate.append(raw + separator)
            english.append(raw + separator)
            continue
        try:
            prediction = identify(prose)
        except Exception:
            languages["und"] = None
            failure = ProcessingStatus.MODEL_UNAVAILABLE
            warnings.append("Language identification failed.")
            break
        language = _route(prose, prediction)
        if language == "unsupported":
            failure = ProcessingStatus.UNSUPPORTED_LANGUAGE
            warnings.append("Unsupported clause language.")
            break
        languages[language] = None
        warnings.extend(prediction.warnings)
        if language == "en":
            intermediate.append(raw + separator)
            english.append(raw + separator)
            continue
        if language == "und":
            failure = (
                ProcessingStatus.MODEL_UNAVAILABLE
                if prediction.status == LanguageStatus.MODEL_UNAVAILABLE
                else ProcessingStatus.AMBIGUOUS_LANGUAGE
            )
            warnings.append("Insufficient or conflicting clause language evidence.")
            break
        if prediction.languages != [language]:
            warnings.append("Regional wording guided routing of an uncertain or mixed clause.")

        offset = start + len(raw) - len(raw.lstrip())
        occurrences = tuple(
            e.model_copy(update={"start": e.start - offset, "end": e.end - offset})
            for e in entities[first:entity_index]
        )
        protected = protect_occurrences(clause, occurrences)
        native, remainder = clause, prose
        if "Latn" in clause_scripts:
            converted = _convert_words(
                clause, protected, language, transliterator, native_context="Deva" in clause_scripts,
            )
            if converted.transliterated_text is None:
                failure = converted.status
                warnings.append(converted.warning or "Transliteration failed.")
                break
            native = converted.transliterated_text
            if native != clause:
                transliterated = True
                protected = protect_occurrences(native, converted.output_entities)
                remainder = _mask_entities(native, converted.output_entities)
        terms = {word.lower() for word in _LATIN.findall(remainder)}
        if terms:
            if not terms <= _TERMS:
                languages["und"] = None
                failure = ProcessingStatus.AMBIGUOUS_LANGUAGE
                warnings.append("Unresolved Latin words in a regional clause.")
                break
            languages["en"] = None
        if len(_NEGATION.findall(remainder)) > 1:
            languages["und"] = None
            failure = ProcessingStatus.AMBIGUOUS_LANGUAGE
            warnings.append("Multiple negations require contextual review.")
            break
        translated = _translate_protected(native, protected, language, translator, _TERMS)
        if not translated.english_analysis_text:
            failure = translated.status
            warnings.extend(translated.warnings)
            break
        output = translated.english_analysis_text
        leading = raw[:len(raw) - len(raw.lstrip())]
        trailing = raw[len(raw.rstrip()):]
        intermediate.append(raw.replace(clause, native, 1) + separator)
        if separator:
            output = output.removesuffix(".")
        english.append(leading + output + trailing + separator.replace("।", ".").replace("॥", "."))
        changed = True

    if not languages and failure is None:
        failure = ProcessingStatus.AMBIGUOUS_LANGUAGE
    output = "".join(english)
    if changed and not failure and (
        Counter((e.kind, e.value) for e in extract_entities(output))
        != Counter((e.kind, e.value) for e in entities)
    ):
        failure = ProcessingStatus.ENTITY_VALIDATION_FAILED
        warnings.append("Combined entity values or counts changed.")
    status = failure or (ProcessingStatus.SUCCESS if changed else ProcessingStatus.BYPASSED)
    detection = LanguageStatus.MIXED if len(languages) > 1 else LanguageStatus.IDENTIFIED
    if "und" in languages or not languages:
        detection = LanguageStatus.AMBIGUOUS
    if failure == ProcessingStatus.UNSUPPORTED_LANGUAGE:
        detection = LanguageStatus.UNSUPPORTED
    if failure == ProcessingStatus.MODEL_UNAVAILABLE and "und" in languages:
        detection = LanguageStatus.MODEL_UNAVAILABLE
    normalized = []
    cursor = 0
    for entity in entities:
        normalized.extend((normalize("NFC", text[cursor:entity.start]), entity.value))
        cursor = entity.end
    normalized.append(normalize("NFC", text[cursor:]))
    return PreprocessingResult(
        original_text=text, entities=entities,
        normalized_text="".join(normalized),
        transliterated_text="".join(intermediate) if transliterated and not failure else None,
        english_analysis_text=output if not failure else None,
        detection=LanguageDetection(languages=list(languages) or ["und"], scripts=scripts, status=detection),
        status=status, warnings=list(dict.fromkeys(warnings)),
    )
