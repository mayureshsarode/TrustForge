"""
evidence_status.py
==================
PRISM | Layer 3: evidence completeness and verdict gating.

The Central Brain needs a number for every feature, so a missing score has to be passed
as 0.0. These helpers remember which scores were really missing and stop a "Safe" verdict
that rests on them. They never raise, lower or invent a threat score, and they never
soften a Malicious/Suspicious verdict.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Optional

INCONCLUSIVE = "Inconclusive"
QR_RISK_ATTENTION = 0.35   # Module 3's own "suspicious" threshold
QR_RISK_STRONG = 0.75      # Module 3 gives this only to call-forwarding codes and bait payees
URL_CONFIRMED = 0.65       # Central Brain's existing URL rule floor


@dataclass
class Channel:
    """Outcome of one analysis service. `requested` is False when it was not needed."""

    name: str
    requested: bool = False
    data: Optional[dict] = None
    failure: Optional[str] = None
    note: Optional[str] = None  # a limitation of a result that is still usable

    def score(self, key: str) -> Optional[float]:
        value = (self.data or {}).get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0.0 <= value <= 1.0:
            return None
        return float(value)


def read_response(name: str, response: Any) -> Channel:
    """Turn an HTTP response (or the exception raised instead) into a Channel."""
    if isinstance(response, BaseException):
        kind = "timed out" if "timeout" in type(response).__name__.lower() else "is unavailable"
        return Channel(name, True, None, f"{name} {kind}.")
    if response.status_code != 200:
        return Channel(name, True, None, f"{name} failed (HTTP {response.status_code}).")
    try:
        data = response.json()
    except ValueError:
        data = None
    if not isinstance(data, dict):
        return Channel(name, True, None, f"{name} returned an unreadable response.")
    return Channel(name, True, data)


def require_score(channel: Channel, key: str) -> None:
    """Mark a channel as failed when it answered without the score it exists to provide."""
    if channel.requested and channel.failure is None and channel.score(key) is None:
        channel.failure = f"{channel.name} did not return a result."


def text_score_without_url(text_data: dict, url_risk_score: Optional[float]) -> Optional[float]:
    """
    Module 1 raises its text score to 0.95 when the text contains a spoofed link. If Module 3
    already reports that link as a confirmed URL risk, use the language-only score so the same
    link is not counted in both features.
    """
    fused, language = text_data.get("final_text_score"), text_data.get("model_confidence")
    flagged = (text_data.get("url_analysis") or {}).get("is_url_threat")
    if flagged and (url_risk_score or 0.0) >= URL_CONFIRMED and "model_confidence" in text_data and language is None:
        return None  # the link was the only evidence; the wording itself was not scored
    if flagged and (url_risk_score or 0.0) >= URL_CONFIRMED and isinstance(language, (int, float)):
        return min(fused, max(0.01, float(language)))
    return fused


def _payloads(link_qr: dict) -> list[dict]:
    return (link_qr.get("qr_analysis") or {}).get("payloads") or []


def qr_model_input(link_qr: Optional[dict], mismatch: Optional[float]) -> float:
    """
    Value for the model's existing QR feature. That feature has always covered contradictions
    plus two strong QR-only signals: call-forwarding codes and bait payee names. Weaker QR
    risks are reported but do not change the score.
    """
    qr_risk = (link_qr or {}).get("qr_risk_score") or 0.0
    return max(mismatch or 0.0, qr_risk if qr_risk >= QR_RISK_STRONG else 0.0)


def gate_verdict(result: dict, channels: list[Channel], link_qr: Optional[dict], is_authenticated: bool) -> dict:
    """
    Add completeness information to a Central Brain result, and replace an unsupported
    "Safe" with "Inconclusive" (threat_probability None). Mutates and returns *result*.
    """
    link_qr = link_qr or {}
    reasons = [c.failure or c.note for c in channels if c.requested and (c.failure or c.note)]
    reasons += [n.get("message", "") for n in link_qr.get("incomplete_reasons") or []]
    partial = bool(reasons)

    qr_risk = link_qr.get("qr_risk_score") or 0.0
    if qr_risk >= QR_RISK_ATTENTION and result.get("classification") == "Safe":
        reasons.append("The QR code itself has suspicious characteristics that need review.")
    age = (result.get("features_used") or {}).get("domain_age")
    url_risk = link_qr.get("url_risk_score") or 0.0
    if age is not None and age < 0 and url_risk >= QR_RISK_ATTENTION and result.get("classification") == "Safe":
        reasons.append("The link has suspicious characteristics and the age of its domain could not be checked.")
    if (link_qr.get("qr_mismatch_score") or 0.0) >= QR_RISK_ATTENTION and result.get("classification") == "Safe":
        reasons.append("The QR details do not match what the message says.")
    if any(p.get("payment_intent") and p.get("claim_mismatch_score") is None for p in _payloads(link_qr)):
        reasons.append("The payment QR could not be compared with a clear claim, and the payee is not verified.")

    assessed = any(c.requested and not c.failure for c in channels if c.name != LINK_QR) or any(
        link_qr.get(k) is not None for k in ("qr_risk_score", "url_risk_score", "qr_mismatch_score")
    )
    if not assessed:
        reasons.append("No risk score could be calculated for this submission.")
    reasons = list(dict.fromkeys(r for r in reasons if r))

    result["analysis_status"] = "partial" if partial else "complete"
    result["incomplete_reasons"] = reasons
    result["provisional_score"] = None
    result["authentication_conflict"] = None

    if is_authenticated:
        # Existing policy: a verified signature decides the verdict. Only report disagreement.
        strongest = max(qr_risk, link_qr.get("url_risk_score") or 0.0, link_qr.get("qr_mismatch_score") or 0.0)
        if strongest >= QR_RISK_ATTENTION:
            result["authentication_conflict"] = (
                "The sender is authenticated, but the link or QR in this content has suspicious characteristics. "
                "Confirm with the sender through an official channel before acting on it."
            )
    elif result.get("classification") == "Safe" and reasons:
        result["provisional_score"] = result["threat_probability"]
        result["threat_probability"] = None
        result["classification"] = INCONCLUSIVE
        result["risk_level"] = "Unknown"
        result["analysis_status"] = "inconclusive"
    return result


def unconfirmed_media(result: dict, text: Channel, media: dict) -> Optional[str]:
    """
    Which headline fits a recording whose words were read and show no scam signs, but whose
    speaker or picture could not be confirmed. None when the words were not properly read.
    """
    if result.get("classification") != INCONCLUSIVE or (result.get("scam_analysis") or {}).get("types"):
        return None
    if not (media.get("extracted_ocr_text") or "").strip() or not text.requested or text.failure or text.note:
        return None
    if media.get("speech_unread"):
        return None  # there is sound, but no speech came out of it: silence, music or a failed reading
    if media.get("has_video") is False:
        return "UnconfirmedAudio"
    return "UnconfirmedVideo" if media.get("video_error") else None


LINK_QR = "Link and QR analysis"
TEXT = "Text analysis"
MEDIA = "Video and audio analysis"


def _mask(value: Optional[str]) -> Optional[str]:
    if not value:
        return value
    return value[:2] + "***" if len(value) > 4 else "***"


def redact_for_storage(link_qr: Optional[dict]) -> Optional[dict]:
    """Copy of the evidence for scan history, without data that is not needed to explain it."""
    if not link_qr:
        return None
    stored = copy.deepcopy(link_qr)
    qr = stored.get("qr_analysis") or {}
    if qr.get("ocr_text"):
        qr["ocr_text"] = ""  # already kept in raw_context_text
    for payload in qr.get("payloads") or []:
        payment = payload.get("payment_intent")
        if payment:
            payload["raw_payload"] = "[payment payload not stored]"
            payment["raw_params"] = {}
            payment["transaction_ref"] = _mask(payment.get("transaction_ref"))
        elif payload.get("payload_type") in ("wifi", "sms", "phone"):
            payload["raw_payload"] = f"[{payload['payload_type']} payload not stored]"
    return stored


def fallback_report(result: dict, link_qr: Optional[dict]) -> dict:
    """Deterministic report in the LLM report's format, used when the LLM is unavailable."""
    link_qr = link_qr or {}
    verdict = result.get("classification")
    score = result.get("threat_probability")
    if verdict == INCONCLUSIVE:
        summary = ["TrustForge could not reach a verdict. This does not mean the content is safe."]
    elif verdict == "Safe":
        summary = [f"No significant threat was found in the checks that were completed (threat score {int(score + 0.5)}/100)."]
    else:
        summary = [f"This content was assessed as {str(verdict).lower()} (threat score {int(score + 0.5)}/100)."]
    summary += [str(e) for e in (link_qr.get("evidence") or [])[:4]]
    if result.get("incomplete_reasons"):
        summary.append("Not fully checked: " + " ".join(result["incomplete_reasons"][:4]))
    if result.get("authentication_conflict"):
        summary.append(result["authentication_conflict"])
    if result.get("model_notice"):
        summary.append(result["model_notice"])
    titles = ["IMMEDIATE ACTION", "PRECAUTION", "VERIFICATION", "SECURITY TIP"]
    return {
        "summary": summary,
        "recommended_actions": [
            {"title": titles[min(i, 3)], "description": text}
            for i, text in enumerate(safe_actions(result, link_qr)[:4])
        ],
    }


def safe_actions(result: dict, link_qr: Optional[dict]) -> list[str]:
    """Module 3's deterministic advice, or general advice when it has none."""
    actions = list((link_qr or {}).get("safe_actions") or [])
    if (result.get("scam_analysis") or {}).get("types"):
        actions += [a for a in result["guidance"]["en"]["actions"] if a not in actions]
    if actions:
        return actions
    if result.get("classification") == "Safe":
        return ["Stay cautious: confirm unexpected requests for money or personal details through an official channel."]
    return [
        "Do not send money or share passwords, OTPs or a UPI PIN because of this content.",
        "Contact the organisation using details from its official website, not from this message.",
        "If you have already paid or shared details, call 1930 or report it at cybercrime.gov.in, and contact your bank.",
    ]
