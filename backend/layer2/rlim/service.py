"""Reusable direct-text entry point. Model weights load on first use."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from .indicxlit import IndicXlitTransliterator
from .interfaces import LanguageIdentifier, Translator, Transliterator
from .language import IndicLIDIdentifier
from .mixed import _clear_english, _LATIN, _process_clauses
from .schemas import LanguageDetection, LanguageStatus, PreprocessingResult
from .translation import IndicTrans2Translator


class RLIMService:
    """Reuse one instance across messages. The model directory holds ftn.bin,
    ftr.bin and indicxlit/. IndicTrans2 uses the Hugging Face cache.
    """

    def __init__(
        self,
        model_dir: Path | None = None,
        *,
        identifier: LanguageIdentifier | None = None,
        transliterator: Transliterator | None = None,
        translator: Translator | None = None,
    ):
        root = model_dir or Path.home() / ".local" / "share" / "prism-rlim"
        if identifier is None:
            identifier = IndicLIDIdentifier(native_model=root / "ftn.bin", roman_model=root / "ftr.bin")
            self._identify = identifier.identify_prose
        else:
            self._identify = identifier.identify
        self._transliterator = transliterator or IndicXlitTransliterator(root / "indicxlit")
        self._translator = translator or IndicTrans2Translator()

    def process(self, text: str) -> PreprocessingResult:
        """Preserve original offsets and return English only for fully resolved messages."""
        if not isinstance(text, str):
            raise TypeError("RLIM expects text")

        @lru_cache(maxsize=64)
        def identify(prose: str) -> LanguageDetection:
            if prose.isascii() and _clear_english(set(_LATIN.findall(prose.lower()))):
                return LanguageDetection(
                    languages=["en"], scripts=["Latn"], status=LanguageStatus.IDENTIFIED
                )
            return self._identify(prose)

        return _process_clauses(text, identify, self._transliterator, self._translator)
