"""
TrustForge's own scam-message model (TF-IDF + logistic regression, see evaluation/train_message_model.py).

Optional: without scikit-learn or the model file nothing else changes.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from layer2.shared.scam_detector import SCAM_TYPES, is_safety_advice

log = logging.getLogger(__name__)
MODEL_PATH = Path(__file__).with_name("models") / "message_model.joblib"

MIN_WORDS = 8       # a few words are not enough to judge
ORIGINAL_THRESHOLD = 0.8  # Hindi/Marathi wording itself; the model saw little of it, so it must be surer
MODEL_SCORE = 0.5  # the model alone is weaker evidence than a recognised scam pattern

_LINK = re.compile(r"https?|www\.|<\s*(?:url|link)|://|\b[a-z0-9-]+\.(?:com|in|net|org|co|info|xyz|top|online|site|shop|click|live|app|link)\b", re.I)
_ASKS = re.compile(_LINK.pattern + r"|(?:\+?\d[\s-]?){10,}|<phone|\b(?:reply|call|contact|whats ?app|telegram|click|tap|join|claim|verify|confirm|pay|send|transfer|deposit|install|download)\b", re.I)
_URL = re.compile(r"<\s*(?:url|link)\s*>|(?:https?\s*:?\s*//|www\.)\S*", re.I)
_TAG = re.compile(r"<[a-z_ ]+>", re.I)


def normalise(text: str) -> str:
    """Same form for every source: links, masked values and digits must not reveal where a message came from."""
    text = _URL.sub(" zurl ", text)
    text = _TAG.sub(" 0 ", text)
    text = re.sub(r"\d+(?:[.,]\d+)*", "0", text.lower())
    return " ".join(re.sub(r"[^\w\s\u0900-\u097F₹$%!?]", " ", text).split())


@lru_cache(maxsize=1)
def _load():
    try:
        import joblib
        return joblib.load(MODEL_PATH)
    except Exception as exc:
        log.warning("Scam-message model not available: %s", exc)
        return None


def model_score(text: str) -> Optional[float]:
    """0..1, or None when the model is missing or the text is too short."""
    loaded, clean = _load(), normalise(text)
    if loaded is None or len(clean.split()) < MIN_WORDS:
        return None
    return round(float(loaded["model"].predict_proba([clean])[0, 1]), 3)


def add_model_opinion(result: dict[str, Any], text: str, original: str = "") -> dict[str, Any]:
    """
    Let the trained model raise a scam result, never lower it. `text` is English or a translation of `original`.

    It counts only when the message wants something from the reader (a link, number or request) and is
    not itself safety advice: without that, ordinary bank notices look too much like scams to it.
    """
    score = model_score(text)
    if score is None:
        return result
    result["checked_by"].append("model")
    result["model_score"] = score
    sure = score >= _load()["alert_threshold"] or (model_score(original) or 0) >= ORIGINAL_THRESHOLD
    if result["types"] or not sure or not _ASKS.search(text) or is_safety_advice(text):
        return result
    kind = "phishing_link" if _LINK.search(text) else "social_engineering"
    result["types"] = [{"id": kind, "label": SCAM_TYPES[kind], "score": MODEL_SCORE}]
    result["score"] = max(result["score"], MODEL_SCORE)
    result["llm_reason"] = result.get("llm_reason") or "Our trained model finds this similar to known scam messages"
    return result
