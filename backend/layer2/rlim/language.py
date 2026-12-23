"""Script detection and optional IndicLID FastText language identification."""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from threading import Lock
from typing import Iterator, Sequence

from .config import RLIMConfig
from .entities import extract_entities
from .schemas import LanguageDetection, LanguageStatus


_CLAUSE_BREAK = re.compile(r"[\r\n.!?,;।॥]+")
_LANGUAGE_TAGS = {"eng": "en", "hin": "hi", "mar": "mr"}
_SUPPORTED_SCRIPTS = ("Latn", "Deva")
_LOAD_LOCK = Lock()


def _letter_script(letter: str) -> str | None:
    if not letter.isalpha():
        return None
    codepoint = ord(letter)
    if 0x0900 <= codepoint <= 0x097F or 0xA8E0 <= codepoint <= 0xA8FF:
        return "Deva"
    if "LATIN" in unicodedata.name(letter, "").split():
        return "Latn"
    return "Zzzz"  # An alphabetic script outside the initial Latin/Devanagari scope.


def detect_scripts(text: str) -> list[str]:
    """Report alphabetic scripts by first occurrence, ignoring digits and punctuation."""
    scripts: dict[str, None] = {}
    for char in text:
        script = _letter_script(char)
        if script is not None:
            scripts.setdefault(script, None)
    return list(scripts)


def _script_runs(text: str) -> Iterator[tuple[str, str]]:
    start = 0
    current = None
    for offset, char in enumerate(text):
        script = _letter_script(char)
        if script is None or script == current:
            continue
        if current is not None:
            yield current, text[start:offset]
        start, current = offset, script
    if current is not None:
        yield current, text[start:]


def _language_text(text: str) -> str:
    # Remove identifiers from the model input without joining adjacent words.
    parts: list[str] = []
    start = 0
    for entity in extract_entities(text):
        parts.extend((text[start:entity.start], " "))
        start = entity.end
    parts.append(text[start:])
    return "".join(parts)


def _samples(text: str) -> Iterator[str]:
    words = [word for word in text.split() if any(char.isalpha() for char in word)]
    if len(words) < 2:
        return
    yield " ".join(words)
    # Overlapping samples can expose switches within an all-Latin clause.
    window = 4
    if len(words) > window:
        last = len(words) - window
        for offset in range(0, last, 2):
            yield " ".join(words[offset:offset + window])
        yield " ".join(words[last:])


@lru_cache(maxsize=2)
def _load_fasttext(path: Path):
    if not path.is_file():
        raise FileNotFoundError(str(path))
    import fasttext

    return fasttext.load_model(str(path))


class IndicLIDIdentifier:
    """Route text to the released IndicLID FTN and FTR FastText artifacts.

    The tested fasttext-wheel 0.9.2 runtime uses NumPy 1.26.4. NumPy 2.2.6
    returned repeated top-two scores in that wheel during verification.
    """

    def __init__(
        self,
        *,
        native_model: Path | None = None,
        roman_model: Path | None = None,
        config: RLIMConfig = RLIMConfig(),
        min_score: float = 0.60,
        min_margin: float = 0.15,
    ):
        if not (0 <= min_score <= 1 and 0 <= min_margin <= 1):
            raise ValueError("IndicLID score and margin thresholds must be between 0 and 1")
        self._paths = {"Deva": native_model, "Latn": roman_model}
        self._supported = {"en", *config.regional_languages}
        self._min_score = min_score
        self._min_margin = min_margin

    def _language_label(self, script: str, labels: Sequence[str], scores: Sequence[float]) -> str:
        if len(labels) < 2 or len(scores) < 2:
            return "und"
        first, second = scores[:2]
        # FastText can return a score fractionally above one.
        if not (0 <= second <= first <= 1.0001):
            return "und"
        if first < self._min_score or first - second < self._min_margin:
            return "und"
        code, _, predicted_script = labels[0].removeprefix("__label__").partition("_")
        if predicted_script != script or len(code) != 3 or not code.isascii() or not code.isalpha():
            return "und"
        return _LANGUAGE_TAGS.get(code, code)

    def identify(self, text: str) -> LanguageDetection:
        """Identify language evidence in raw text before entity placeholders are inserted."""
        return self.identify_prose(_language_text(text))

    def identify_prose(self, language_text: str) -> LanguageDetection:
        """Identify a segment whose entities have already been masked."""
        scripts = detect_scripts(language_text)
        samples: dict[str, list[str]] = {script: [] for script in _SUPPORTED_SCRIPTS}
        languages: dict[str, None] = {}
        warnings: list[str] = []
        for clause in _CLAUSE_BREAK.split(language_text):
            for script, run in _script_runs(clause):
                if script in samples:
                    candidates = list(_samples(run))
                    samples[script].extend(candidates)
                    if not candidates:
                        languages["und"] = None

        for script in scripts:
            if script not in samples:
                languages["und"] = None
                continue
            if not samples[script]:
                continue
            try:
                path = self._paths[script]
                if path is None:
                    raise FileNotFoundError
                with _LOAD_LOCK:
                    model = _load_fasttext(path)
                texts = list(dict.fromkeys(samples[script]))
                labels, scores = model.predict(texts, k=2)
                if len(labels) != len(texts) or len(scores) != len(texts):
                    raise ValueError("Unexpected IndicLID batch size")
            except (ImportError, OSError, RuntimeError, ValueError):
                languages["und"] = None
                warnings.append(f"IndicLID model unavailable for {script}.")
                continue

            for sample_labels, sample_scores in zip(labels, scores):
                languages.setdefault(self._language_label(script, sample_labels, sample_scores), None)

        known = languages.keys() - {"und"}
        if len(scripts) > 1 or len(known) > 1:
            status = LanguageStatus.MIXED
        elif warnings:
            status = LanguageStatus.MODEL_UNAVAILABLE
        elif scripts == ["Zzzz"]:
            status = LanguageStatus.UNSUPPORTED
        elif not known or "und" in languages:
            status = LanguageStatus.AMBIGUOUS
        elif known - self._supported:
            status = LanguageStatus.UNSUPPORTED
        else:
            status = LanguageStatus.IDENTIFIED
        return LanguageDetection(
            languages=list(languages) or ["und"],
            scripts=scripts,
            status=status,
            warnings=warnings,
        )
