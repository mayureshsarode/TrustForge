from dataclasses import dataclass


@dataclass(frozen=True)
class RLIMConfig:
    """Regional languages enabled for conversion into English."""

    regional_languages: tuple[str, ...] = ("hi", "mr")
