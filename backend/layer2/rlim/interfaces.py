from typing import Protocol

from .schemas import LanguageDetection


class LanguageIdentifier(Protocol):
    def identify(self, text: str) -> LanguageDetection:
        """Identify the languages and scripts of a text segment."""
        ...


class Transliterator(Protocol):
    def transliterate(self, text: str, *, language: str) -> str:
        """Convert a Romanized regional span into its native script."""
        ...


class Translator(Protocol):
    def translate(self, text: str, *, source_language: str) -> str:
        """Translate native-script regional text into English."""
        ...
