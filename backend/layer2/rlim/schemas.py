from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, model_validator


class ProcessingStatus(str, Enum):
    SUCCESS = "success"
    BYPASSED = "bypassed"
    PARTIAL = "partial"
    UNSUPPORTED_LANGUAGE = "unsupported_language"
    AMBIGUOUS_LANGUAGE = "ambiguous_language"
    MODEL_UNAVAILABLE = "model_unavailable"
    TRANSLITERATION_FAILED = "transliteration_failed"
    TRANSLATION_FAILED = "translation_failed"
    ENTITY_VALIDATION_FAILED = "entity_validation_failed"


EntityKind = Literal["url", "phone", "upi_id", "email", "amount", "identifier"]


class EntityOccurrence(BaseModel):
    """An exact slice of the original text, indexed by Python code points."""

    kind: EntityKind
    value: str = Field(min_length=1)
    start: int = Field(ge=0, strict=True)
    end: int = Field(gt=0, strict=True)

    @model_validator(mode="after")
    def validate_length(self) -> EntityOccurrence:
        if self.end - self.start != len(self.value):
            raise ValueError("Entity offsets must span its exact value")
        return self


class LanguageStatus(str, Enum):
    IDENTIFIED = "identified"
    MIXED = "mixed"
    AMBIGUOUS = "ambiguous"
    UNSUPPORTED = "unsupported"
    MODEL_UNAVAILABLE = "model_unavailable"


class LanguageDetection(BaseModel):
    """Language and script labels for the text submitted to the detector."""

    # Language tags such as "en", "hi", "mr", or "und" (undetermined).
    languages: list[str] = Field(default_factory=list)
    # ISO 15924 script codes such as "Latn" and "Deva".
    scripts: list[str] = Field(default_factory=list)
    status: LanguageStatus = LanguageStatus.AMBIGUOUS
    warnings: list[str] = Field(default_factory=list)


class PreprocessingResult(BaseModel):
    original_text: str
    normalized_text: str | None = None
    transliterated_text: str | None = None
    english_analysis_text: str | None = Field(default=None, min_length=1)
    detection: LanguageDetection = Field(default_factory=LanguageDetection)
    entities: list[EntityOccurrence] = Field(default_factory=list)
    status: ProcessingStatus
    warnings: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_result(self) -> PreprocessingResult:
        if self.status in (ProcessingStatus.SUCCESS, ProcessingStatus.BYPASSED):
            if not self.english_analysis_text or not self.english_analysis_text.strip():
                raise ValueError("Successful preprocessing requires nonblank English analysis text")
        elif self.status != ProcessingStatus.PARTIAL and self.english_analysis_text is not None:
            raise ValueError("Failed preprocessing cannot supply English analysis text")

        previous_end = 0
        for entity in self.entities:
            if entity.start < previous_end:
                raise ValueError("Entity occurrences must be ordered and non-overlapping")
            if self.original_text[entity.start:entity.end] != entity.value:
                raise ValueError("Entity value does not match the original text at its offsets")
            previous_end = entity.end
        return self
