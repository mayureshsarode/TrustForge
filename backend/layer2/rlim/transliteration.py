"""Selective Romanized word conversion for one identified regional language."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .entities import EntityValidationError, ProtectedText, protect_entities
from .indicxlit import TransliterationUnavailable
from .interfaces import Transliterator
from .language import detect_scripts
from .schemas import EntityOccurrence, LanguageDetection, LanguageStatus, ProcessingStatus


@dataclass(frozen=True)
class TransliterationResult:
    """Intermediate result. Successful transliteration still requires translation."""

    original_text: str
    entities: tuple[EntityOccurrence, ...]
    status: ProcessingStatus
    transliterated_text: str | None = None
    warning: str | None = None
    output_entities: tuple[EntityOccurrence, ...] = ()


# Positive selection keeps unknown English terms, names and abbreviations intact.
# Shared words alone cannot decide Hindi versus Marathi.
_SHARED = frozenset("paise paisa rupaye rupay aaj kal abhi tum".split())
_VERBS = {
    "hi": frozenset(
        "bhejo bhejna bhejiye bhejen bheje bhej batao batana bataye batayen "
        "karo karna kare karein kijiye dena dijiye kholo kholna dabao bataiye "
        "milega hoga hai hain chahiye".split()
    ),
    "mr": frozenset(
        "pathva pathava pathvu pathavu pathav pathavayche pathavaycha kara karu "
        "sanga sangu deu dya ughada ughadu daba dabu aahe ahe pahije".split()
    ),
}
_WORDS = {
    "hi": frozenset(
        "kisi kisiko ko koi bhi kabhi apna apni apne aap aapko "
        "mujhe mera meri ye yeh galat baat turant jaldi par se ke liye mein aur".split()
    ),
    "mr": frozenset(
        "tumhi tumcha tumchi tumche tumhala maza majha majhi "
        "konala konalahi kadhihi var la ya ani aani fakt lagech".split()
    ),
}
# Context-gated spellings for negations and words the greedy model misread.
_SPELLINGS = {
    "hi": {
        "mat": "मत", "nahi": "नहीं", "nahin": "नहीं", "nhi": "नहीं", "na": "न",
        "kripya": "कृपया", "kripaya": "कृपया",
        "abhi": "अभी", "dena": "देना",
    },
    "mr": {
        "naka": "नका", "nako": "नको", "nahi": "नाही", "naahi": "नाही",
        "mala": "मला", "krupaya": "कृपया", "krupya": "कृपया",
        "abhi": "अभी", "lagech": "लगेच",
    },
}
_WORD = re.compile(r"\w+(?:['’\-]\w+)*")
_MARKER = re.compile(r"\[\[RLIM_[0-9]+_[0-9]+\]\]")
_CLAUSE = re.compile(r"[^.!?;।॥,\r\n]+")
_NATIVE_WORD = re.compile(r"[\u0904-\u0939\u0958-\u0961][\u0900-\u0963]*")


def romanized_languages(words: set[str]) -> set[str]:
    """Require a regional verb and a second cue before overriding weak LID."""
    return {
        lang for lang, verbs in _VERBS.items()
        if words & verbs and len(words & (_SHARED | _WORDS[lang] | verbs | _SPELLINGS[lang].keys())) >= 2
    }


def transliterate_romanized(
    text: str, *, detection: LanguageDetection, transliterator: Transliterator
) -> TransliterationResult:
    """Use language evidence plus local vocabulary, never script alone."""
    protected = protect_entities(text)
    # Preserve string indices while excluding placeholders from language evidence.
    prose = _MARKER.sub(lambda match: " " * len(match.group()), protected.text)

    def result(status: ProcessingStatus, warning: str):
        return TransliterationResult(text, protected.entities, status, warning=warning)

    if detection.status == LanguageStatus.MODEL_UNAVAILABLE:
        return result(ProcessingStatus.MODEL_UNAVAILABLE, "Language identification unavailable.")
    if detection.status == LanguageStatus.UNSUPPORTED:
        return result(ProcessingStatus.UNSUPPORTED_LANGUAGE, "Unsupported language.")
    if (
        detection.status != LanguageStatus.IDENTIFIED
        or len(detection.languages) != 1
        or detection.scripts != ["Latn"]
        or detect_scripts(prose) != ["Latn"]
    ):
        return result(ProcessingStatus.AMBIGUOUS_LANGUAGE, "Requires a single identified Latin-script language.")

    language = detection.languages[0]
    if language == "en":
        return TransliterationResult(text, protected.entities, ProcessingStatus.BYPASSED, text)
    if language not in _VERBS:
        return result(ProcessingStatus.UNSUPPORTED_LANGUAGE, "Unsupported Romanized language.")

    return _convert_words(text, protected, language, transliterator, native_context=False)


def _convert_words(
    text: str, protected: ProtectedText, language: str, transliterator: Transliterator,
    *, native_context: bool,
) -> TransliterationResult:
    """Convert known words when the clause or its native context supports the language."""
    prose = _MARKER.sub(lambda match: " " * len(match.group()), protected.text)

    def result(status: ProcessingStatus, warning: str):
        return TransliterationResult(text, protected.entities, status, warning=warning)

    selected = _SHARED | _WORDS[language] | _VERBS[language] | _SPELLINGS[language].keys()
    converted: dict[str, str] = {}
    partial = False
    pieces = []
    cursor = 0
    for clause in _CLAUSE.finditer(prose):
        words = [
            match for match in _WORD.finditer(prose, clause.start(), clause.end())
            if any(c.isalpha() for c in match.group())
        ]
        candidates = {word.group().lower() for word in words if not word.group().isupper()}
        if not native_context and language not in romanized_languages(candidates):
            partial |= bool(words)
            continue
        for match in words:
            token = match.group()
            word = token.lower()
            if token.isupper() or word not in selected:
                partial = True
                continue
            if word not in converted:
                try:
                    native = _SPELLINGS[language].get(word) or transliterator.transliterate(
                        word, language=language
                    )
                except TransliterationUnavailable:
                    return result(ProcessingStatus.MODEL_UNAVAILABLE, "IndicXlit unavailable.")
                except Exception:
                    return result(ProcessingStatus.TRANSLITERATION_FAILED, "IndicXlit inference failed.")
                if not isinstance(native, str) or not _NATIVE_WORD.fullmatch(native):
                    return result(ProcessingStatus.TRANSLITERATION_FAILED, "Invalid transliterated word.")
                converted[word] = native
            pieces.extend((protected.text[cursor:match.start()], converted[word]))
            cursor = match.end()

    if not converted and not native_context:
        return result(ProcessingStatus.AMBIGUOUS_LANGUAGE, "Insufficient regional word evidence.")
    pieces.append(protected.text[cursor:])
    try:
        restored, occurrences = protected.restore_with_occurrences("".join(pieces))
    except EntityValidationError:
        return result(ProcessingStatus.ENTITY_VALIDATION_FAILED, "Entity restoration failed.")
    if partial:
        return TransliterationResult(
            text, protected.entities, ProcessingStatus.PARTIAL, restored,
            "Unconverted words require contextual language routing.",
            output_entities=occurrences,
        )
    return TransliterationResult(
        text, protected.entities, ProcessingStatus.SUCCESS, restored, output_entities=occurrences
    )
