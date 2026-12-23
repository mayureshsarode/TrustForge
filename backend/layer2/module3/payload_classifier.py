"""
payload_classifier.py
=====================
PRISM | Layer 2 | Module 3: QR Payload Classifier (Stage 3)
Classifies decoded QR payloads into URL, payment intent, phone/USSD, SMS, Wi-Fi
or plain text. Payment parsing and validation live in upi_analyzer.py.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from layer2.module3.schemas import PayloadType, PaymentIntentInfo
from layer2.module3.upi_analyzer import (
    UPI_SCHEMES as _UPI_SCHEMES,
    is_emvco_payment_qr as _is_emvco_payment_qr,
    parse_payment_payload,
)

# Backward-compatible name for existing callers
parse_upi_or_payment_payload = parse_payment_payload

_URL_REGEX = re.compile(
    r"""(?:https?://[^\s<>"']+|www\.[^\s<>"']+)""",
    re.IGNORECASE,
)

_BARE_DOMAIN_REGEX = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|in|org|net|gov\.in|co\.in|org\.in|sbi|io|co|xyz|top|ly|me|gl|site|online|info|biz)"
    r"(?:/[^\s]*)?$",
    re.IGNORECASE,
)

# USSD call-forwarding prefixes widely abused in Indian OTP-hijack scams
_USSD_FORWARD_REGEX = re.compile(r"^\*{1,2}(?:21|61|62|67|401)\*[\d+]+#?$")


def is_ussd_forwarding(payload: str) -> bool:
    """True for *21*/*401*-style codes that silently divert calls (used to hijack OTP calls)."""
    body = re.sub(r"^tel:", "", (payload or "").strip(), flags=re.IGNORECASE).replace("%23", "#")
    return bool(_USSD_FORWARD_REGEX.match(body))


def classify_qr_payload(
    raw_payload: str,
) -> tuple[PayloadType, PaymentIntentInfo | None, list[str]]:
    """
    Classify a decoded QR payload and return:
        (payload_type, payment_intent_info_or_none, extracted_urls)
    """
    payload = (raw_payload or "").strip()
    if not payload:
        return "plain_text", None, []

    lower = payload.lower()

    # 1. Payment intents (UPI URIs, Indian payment deep links, BharatQR EMVCo)
    try:
        scheme = urlparse(payload).scheme.lower()
    except ValueError:  # e.g. an unclosed IPv6 bracket
        scheme = payload.split(":", 1)[0].lower() if ":" in payload else ""
    if scheme in _UPI_SCHEMES or _is_emvco_payment_qr(payload):
        payment_info = parse_upi_or_payment_payload(payload)
        return "payment_intent", payment_info, list(payment_info.embedded_urls)

    # 2. Direct URL payload
    # (script/data schemes are routed here so the URL analyzer can flag them)
    if scheme in ("http", "https", "ftp", "javascript", "vbscript", "data") or _BARE_DOMAIN_REGEX.match(payload):
        normalized = payload if scheme else f"https://{payload}"
        return "url", None, [normalized]

    # 3. Phone or USSD call-forwarding payload
    if lower.startswith("tel:") or is_ussd_forwarding(payload):
        return "phone", None, []

    # 4. SMS payload
    if lower.startswith(("sms:", "smsto:")):
        embedded = _URL_REGEX.findall(payload)
        return "sms", None, embedded

    # 5. Wi-Fi configuration QR
    if payload.upper().startswith("WIFI:"):
        return "wifi", None, []

    # 6. Plain text (still extract any embedded URLs)
    embedded_urls = [u.rstrip(".,:;)") for u in _URL_REGEX.findall(payload)]
    return "plain_text", None, embedded_urls
