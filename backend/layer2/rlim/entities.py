"""Protect exact entity occurrences while surrounding text is transformed."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass

from .schemas import EntityKind, EntityOccurrence


_URL_CHAR = r"""[^\s<>"'।॥]"""
_URL = re.compile(rf"(?<!\w)(?:(?:https?|ftp|upi)://|www\.){_URL_CHAR}+", re.IGNORECASE)
_BARE_URL = re.compile(
    rf"(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+"
    rf"(?:com|in|org|net|gov|sbi|info|biz|io)(?![\w@%+-]|\.[a-z0-9])"
    rf"(?:[/?#]{_URL_CHAR}*)?",
    re.IGNORECASE,
)
_EMAIL = re.compile(
    r"(?<![\w.+-])[a-z0-9_+%-]+(?:\.[a-z0-9_+%-]+)*"
    r"@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?![\w-])",
    re.IGNORECASE | re.ASCII,
)
_UPI_ID = re.compile(
    r"(?<![\w.@+-])[\w.+-]*\w@[a-z][a-z0-9]*(?![\w@-])",
    re.IGNORECASE,
)
_SPACE = r"[ \t\u00A0\u202F]"
_CURRENCY = r"(?:₹|[$€£]|INR\b|Rs\.?(?![^\W\d_])|रु\.?|रू\.?)"
_NUMBER = rf"(?:[+\-−]{_SPACE}*)?\d+(?:[,٬]\d+)*(?:[.٫]\d+)?"
_SCALE = rf"(?:{_SPACE}*(?:crores?|lakhs?|lacs?|thousand|करोड़|करोड|कोटी|लाख|हज़ार|हजार))?"
_AMOUNT = re.compile(
    rf"(?<!\w)(?:{_CURRENCY}{_SPACE}*{_NUMBER}{_SCALE}(?:/-)?"
    rf"|{_NUMBER}{_SCALE}(?:{_SPACE}*(?:{_CURRENCY}|rupees?|रुपये|रुपया|रुपए|रुपयांचा)|/-))"
    r"(?![\w\u0900-\u0903\u093a-\u094f])",
    re.IGNORECASE,
)
_PHONE_SEPARATOR = rf"(?:{_SPACE}|[-‐‑])"
_PHONE = re.compile(
    rf"(?<![\w+＋])(?:[+＋]\d{{8,15}}"
    rf"|(?:[+＋]\d{{1,3}}{_PHONE_SEPARATOR}?)?"
    rf"(?:\d{{5}}{_PHONE_SEPARATOR}\d{{5}}"
    rf"|\d{{4}}{_PHONE_SEPARATOR}\d{{3}}{_PHONE_SEPARATOR}\d{{4}}"
    rf"|(?:\(\d{{3}}\)|\d{{3}}){_PHONE_SEPARATOR}?\d{{3}}{_PHONE_SEPARATOR}\d{{4}}"
    rf"|\d{{10}}))(?!\w)"
)
_ACCOUNT = re.compile(
    rf"\b(?:account|a/c|demat|खाता|खाते)(?:{_SPACE}+(?:no\.?|number|id|नंबर|क्रमांक))?"
    rf"{_SPACE}*[:#]?{_SPACE}*(?P<value>\d{{6,18}})(?!\w)",
    re.IGNORECASE,
)
_IDENTIFIER = re.compile(
    r"(?<!\w)(?:[A-Z]{4}[0०](?:[A-Z]|\d){6}|IN\d{14})(?!\w)",
    re.IGNORECASE,
)

# Higher-priority matches own the entire span, including embedded identifiers.
_PATTERNS: tuple[tuple[EntityKind, re.Pattern[str]], ...] = (
    ("url", _URL),
    ("url", _BARE_URL),
    ("email", _EMAIL),
    ("upi_id", _UPI_ID),
    ("amount", _AMOUNT),
    ("identifier", _ACCOUNT),
    ("identifier", _IDENTIFIER),
    ("phone", _PHONE),
)


class EntityValidationError(ValueError):
    """The transformed text cannot be restored with exact entity fidelity."""


def _url_end(value: str) -> int:
    # Closing delimiters belong to the surrounding prose unless balanced
    # within the URL. Keep ambiguous punctuation on paths, queries and fragments.
    pairs = {")": "(", "]": "[", "}": "{"}
    excess = {close: value.count(close) - value.count(open_) for close, open_ in pairs.items()}
    address = value.split("://", 1)[-1]
    punctuation_end = len(value.rstrip(".,;:!"))
    end = punctuation_end
    while end and excess.get(value[end - 1], 0) > 0:
        excess[value[end - 1]] -= 1
        end -= 1
    if end < punctuation_end or not any(separator in address for separator in "/?#"):
        return end
    return len(value)


def extract_entities(text: str) -> list[EntityOccurrence]:
    """Return non-overlapping entity occurrences in original text order."""
    covered = bytearray(len(text))
    entities: list[EntityOccurrence] = []
    for kind, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            start, end = match.span("value" if pattern is _ACCOUNT else 0)
            if kind == "url":
                end = start + _url_end(text[start:end])
            if any(covered[start:end]):
                continue
            covered[start:end] = b"\x01" * (end - start)
            entities.append(EntityOccurrence(kind=kind, value=text[start:end], start=start, end=end))
    return sorted(entities, key=lambda entity: entity.start)


@dataclass(frozen=True)
class ProtectedText:
    text: str
    entities: tuple[EntityOccurrence, ...]
    _prefix: str

    def restore(self, transformed_text: str) -> str:
        """Restore exact values after verifying the tokens and entity counts."""
        return self.restore_with_occurrences(transformed_text)[0]

    def restore_with_occurrences(self, transformed_text: str) -> tuple[str, tuple[EntityOccurrence, ...]]:
        """Return validated occurrences at their new offsets for the next stage."""
        replacements = {
            f"{self._prefix}{index}]]": entity.value
            for index, entity in enumerate(self.entities)
        }
        token_pattern = re.compile(re.escape(self._prefix) + r"[0-9]+\]\]")
        tokens = token_pattern.findall(transformed_text)
        if (
            Counter(tokens) != Counter(replacements.keys())
            or transformed_text.casefold().count(self._prefix.casefold()) != len(tokens)
        ):
            raise EntityValidationError("Entity placeholders are missing, duplicated, or modified")

        restored = token_pattern.sub(lambda match: replacements[match.group()], transformed_text)
        expected = Counter((entity.kind, entity.value) for entity in self.entities)
        occurrences = tuple(extract_entities(restored))
        actual = Counter((entity.kind, entity.value) for entity in occurrences)
        if actual != expected:
            raise EntityValidationError("Restored entity values or occurrence counts do not match")
        return restored, occurrences


def protect_entities(text: str) -> ProtectedText:
    """Replace each occurrence with its own placeholder in a request-local namespace."""
    return protect_occurrences(text, tuple(extract_entities(text)))


def protect_occurrences(text: str, entities: tuple[EntityOccurrence, ...]) -> ProtectedText:
    """Protect already extracted occurrences with offsets relative to this text."""
    folded_text = text.casefold()
    namespace = 0
    prefix = f"[[RLIM_{namespace}_"
    while prefix.casefold() in folded_text:
        namespace += 1
        prefix = f"[[RLIM_{namespace}_"

    parts: list[str] = []
    cursor = 0
    for index, entity in enumerate(entities):
        parts.extend((text[cursor:entity.start], f"{prefix}{index}]]"))
        cursor = entity.end
    parts.append(text[cursor:])
    return ProtectedText("".join(parts), entities, prefix)
