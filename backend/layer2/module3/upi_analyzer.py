"""
upi_analyzer.py
===============
PRISM | Layer 2 | Module 3: UPI / BharatQR payment payload analysis.

Three concerns are kept separate:
1. Parsing       - what does the payload say?            (PaymentIntentInfo fields)
2. Validation    - is it a well-formed payment request?  (info.validation)
3. Risk          - does it look suspicious?              (info.risk_indicators)

A malformed payload is not automatically malicious, and a well-formed one is not
automatically trustworthy: payee identity is never verified here.
"""

from __future__ import annotations

import re
import unicodedata
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from typing import Optional
from urllib.parse import parse_qsl, urlparse

from layer2.module3.schemas import (
    MandateTerms,
    PaymentIntentInfo,
    RiskIndicator,
    ValidationFinding,
)

# UPI and Indian payment-app deep-link schemes
UPI_SCHEMES = {"upi", "tez", "gpay", "phonepe", "paytmmp", "bhim", "credpay", "amazonpay"}
_SUPPORTED_ACTIONS = {"pay", "collect", "mandate"}

MAX_PARAMS = 50
HIGH_AMOUNT_INR = 5000

# <handle>@<psp>, plus NPCI's account+IFSC / mobile / aadhaar pseudo-handles
_VPA_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9.\-_]{0,254}@"
    r"(?:[A-Za-z][A-Za-z0-9]{1,63}|[A-Za-z0-9]{11}\.ifsc\.npci|(?:mobile|aadhaar)\.npci)$",
    re.IGNORECASE,
)
_AMOUNT_RE = re.compile(r"^\d{1,12}(?:\.\d{1,2})?$")
_URL_IN_VALUE_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.IGNORECASE)
_URL_PARAMS = ("url", "refurl", "callback", "callbackurl", "redirecturl", "returnurl")
_BLANK_VALUES = {"", "null", "undefined"}  # some QR generators emit e.g. "mam=null"

_RECURRENCE_VALUES = {
    "ONETIME", "DAILY", "WEEKLY", "FORTNIGHTLY", "MONTHLY", "BIMONTHLY",
    "QUARTERLY", "HALFYEARLY", "YEARLY", "ASPRESENTED",
}
_AMOUNT_RULES = {"MAX", "EXACT"}

# Distinctive bait words: safe to match inside run-together handles ("refunddesk").
_BAIT_SUBSTRINGS = (
    "refund", "cashback", "lottery", "jackpot", "luckydraw", "winner", "helpline",
    "customercare", "kycupdate", "verification", "subsidy",
)
# Short/ambiguous words: whole-token match only, so "Healthcare" or "Urbia" stay clean.
_IMPERSONATION_TOKENS = {
    "sebi", "rbi", "npci", "uidai", "epfo", "incometax", "kyc", "ekyc", "gov", "govt",
}

# Organisations often named as payee while the UPI ID belongs to someone else
_BRAND_TOKENS = ("sbi", "hdfc", "icici", "axis", "kotak", "zerodha", "groww", "upstox", "licindia")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

class _Findings:
    def __init__(self) -> None:
        self.items: list[ValidationFinding] = []

    def add(self, severity: str, code: str, message: str, field: Optional[str] = None) -> None:
        self.items.append(
            ValidationFinding(code=code, severity=severity, field=field, message=message)  # type: ignore[arg-type]
        )

    def status(self) -> str:
        severities = {f.severity for f in self.items}
        if "error" in severities:
            return "invalid"
        if "unsupported" in severities:
            return "unsupported"
        return "incomplete" if "warning" in severities else "valid"


def _tokens(value: str) -> set[str]:
    return {t for t in re.split(r"[^a-z]+", value.lower()) if t}


def _is_unsafe_char(ch: str) -> bool:
    # Control, bidi-override and zero-width characters, and undecodable bytes.
    # ZWNJ/ZWJ (U+200C/D) are allowed: Indic-script names legitimately use them.
    if ch in "\u200c\u200d":
        return False
    return ch == "\ufffd" or unicodedata.category(ch) in ("Cc", "Cf")


def _parse_amount(raw: Optional[str], field: str, label: str, findings: _Findings) -> Optional[Decimal]:
    """Return a positive finite amount, or None. Problems are recorded as findings."""
    if raw is None:
        return None
    text = raw.strip()
    if _AMOUNT_RE.match(text):
        amount = Decimal(text)
        if amount > 0:
            return amount
        findings.add("error", f"{field}_not_positive", f"{label} must be greater than zero.", field)
        return None

    try:
        parsed: Optional[Decimal] = Decimal(text.replace(",", ""))
    except InvalidOperation:
        parsed = None
    if parsed is not None and not parsed.is_finite():
        findings.add("error", f"{field}_not_finite", f"{label} is not a finite number.", field)
    elif parsed is not None and parsed < 0:
        findings.add("error", f"{field}_negative", f"{label} is negative.", field)
    else:
        findings.add("error", f"{field}_malformed", f"{label} is not a valid decimal amount.", field)
    return None


def _check_vpa(vpa: Optional[str], findings: _Findings) -> None:
    if not vpa:
        findings.add("error", "missing_payee", "Payee UPI ID (pa) is missing.", "pa")
    elif not _VPA_RE.match(vpa):
        findings.add("error", "invalid_vpa", "Payee UPI ID (pa) is not in a valid name@provider format.", "pa")


def _check_merchant_code(mc: Optional[str], findings: _Findings, field: str = "mc") -> None:
    if mc and not re.fullmatch(r"\d{4}", mc):
        findings.add("error", "invalid_merchant_code", "Merchant category code must be exactly 4 digits.", field)


def _is_merchant_code(mc: Optional[str]) -> bool:
    return bool(mc and re.fullmatch(r"\d{4}", mc) and mc != "0000")


# ---------------------------------------------------------------------------
# UPI URI parsing
# ---------------------------------------------------------------------------

def _parse_params(query: str, findings: _Findings) -> tuple[dict[str, str], bool]:
    """Decode query parameters exactly once. Returns (first value per key, has_conflict)."""
    try:
        pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=MAX_PARAMS, errors="replace")
    except ValueError:
        findings.add("error", "too_many_parameters", f"Payload has more than {MAX_PARAMS} parameters.")
        return {}, False

    params: dict[str, str] = {}
    repeated: set[str] = set()
    conflicting: set[str] = set()
    for key, value in pairs:
        name, value = key.strip().lower(), value.strip()
        if name in params:
            (repeated if params[name] == value else conflicting).add(name)
        else:
            params[name] = value

    for name in sorted(conflicting):
        findings.add(
            "error", "conflicting_parameter",
            f"Parameter '{name}' appears more than once with different values; apps may disagree on which one applies.",
            name,
        )
    for name in sorted(repeated - conflicting):
        findings.add("warning", "duplicate_parameter", f"Parameter '{name}' is repeated.", name)

    return {k: v for k, v in params.items() if v.lower() not in _BLANK_VALUES}, bool(conflicting)


def _parse_mandate(params: dict[str, str], findings: _Findings) -> MandateTerms:
    def _date(key: str, label: str) -> Optional[date]:
        raw = params.get(key)
        if raw is None:
            findings.add("warning", f"missing_{key}", f"Mandate {label} date is not stated.", key)
            return None
        try:
            if not re.fullmatch(r"\d{8}", raw):
                raise ValueError
            return datetime.strptime(raw, "%d%m%Y").date()
        except ValueError:
            findings.add("error", f"invalid_{key}", f"Mandate {label} date is not a valid DDMMYYYY date.", key)
            return None

    start = _date("validitystart", "start")
    end = _date("validityend", "end")
    if start and end and end < start:
        findings.add("error", "invalid_mandate_period", "Mandate ends before it starts.", "validityend")

    recur = (params.get("recur") or "").upper() or None
    if recur is None:
        findings.add("warning", "missing_recur", "Mandate frequency is not stated.", "recur")
    elif recur not in _RECURRENCE_VALUES:
        findings.add("error", "invalid_recur", "Mandate frequency is not a recognised value.", "recur")

    rule = (params.get("amrule") or "").upper() or None
    if rule and rule not in _AMOUNT_RULES:
        findings.add("error", "invalid_amrule", "Mandate amount rule must be MAX or EXACT.", "amrule")
    if "am" not in params:
        findings.add("error", "missing_mandate_amount", "Mandate does not state an amount.", "am")

    return MandateTerms(
        recurrence=recur,
        amount_rule=rule,
        valid_from=start.isoformat() if start else None,
        valid_until=end.isoformat() if end else None,
        is_recurring=(recur != "ONETIME") if recur in _RECURRENCE_VALUES else None,
    )


def _extract_urls(params: dict[str, str]) -> list[str]:
    urls = [params[k] for k in _URL_PARAMS if params.get(k)]
    for key, value in params.items():
        if key not in _URL_PARAMS:
            urls.extend(m.rstrip(".,:;)") for m in _URL_IN_VALUE_RE.findall(value))
    return list(dict.fromkeys(urls))


def _parse_upi_uri(payload: str) -> tuple[PaymentIntentInfo, bool]:
    findings = _Findings()
    try:
        parsed = urlparse(payload)
        scheme, path, query = parsed.scheme.lower(), f"{parsed.netloc}{parsed.path}", parsed.query
    except ValueError:
        findings.add("error", "malformed_uri", "Payment link is malformed and could not be parsed.")
        info = PaymentIntentInfo(scheme=payload.split(":", 1)[0].lower() or "upi", currency=None)
        info.validation.findings = findings.items
        info.validation.structure_status = "invalid"
        return info, False

    # upi://pay, upi:pay, tez://upi/pay, phonepe://pay ...
    segments = [s for s in path.lower().split("/") if s]
    if segments and segments[0] == "upi":
        segments = segments[1:]
    action = segments[0] if len(segments) == 1 and segments[0] in _SUPPORTED_ACTIONS else "unknown"
    if action == "unknown":
        findings.add(
            "unsupported", "unsupported_action",
            "The payment action is not one TrustForge recognises (pay, collect or mandate).", "action",
        )

    params, has_conflict = _parse_params(query, findings)
    if any(_is_unsafe_char(ch) for v in params.values() for ch in v):
        findings.add("error", "unsafe_characters", "Payload contains hidden, control or undecodable characters.")
    if re.search(r"%[0-9A-Fa-f]{2}", params.get("pa", "")):
        findings.add("error", "double_encoded_payee", "Payee UPI ID is encoded more than once.", "pa")

    vpa, payee, mc = params.get("pa"), params.get("pn"), params.get("mc")
    if action != "unknown" or vpa:
        _check_vpa(vpa, findings)
    if action != "unknown" and not payee:
        findings.add("warning", "missing_payee_name", "Payee name (pn) is missing.", "pn")

    amount = _parse_amount(params.get("am"), "am", "Amount", findings)
    minimum = _parse_amount(params.get("mam"), "mam", "Minimum amount", findings)
    if amount is not None and minimum is not None and minimum > amount:
        findings.add("error", "minimum_exceeds_amount", "Minimum amount is larger than the amount.", "mam")

    currency = (params.get("cu") or "INR").upper()
    if currency != "INR":
        findings.add("error", "invalid_currency", "UPI payments must be in INR.", "cu")
    _check_merchant_code(mc, findings)

    mandate = _parse_mandate(params, findings) if action == "mandate" else None
    urls = _extract_urls(params)

    info = PaymentIntentInfo(
        scheme=scheme,
        intent_action=action,  # type: ignore[arg-type]
        vpa=vpa,
        payee_name=payee,
        amount=float(amount) if amount is not None else None,
        currency=currency,
        merchant_code=mc,
        transaction_ref=params.get("tr"),
        transaction_note=params.get("tn"),
        mode=params.get("mode"),
        min_amount=float(minimum) if minimum is not None else None,
        embedded_url=urls[0] if urls else None,
        embedded_urls=urls,
        mandate=mandate,
        is_merchant_code_present=_is_merchant_code(mc),
        raw_params=params,
    )
    info.validation.findings = findings.items
    info.validation.structure_status = findings.status()  # type: ignore[assignment]
    return info, has_conflict


# ---------------------------------------------------------------------------
# BharatQR / EMVCo parsing
# ---------------------------------------------------------------------------

def _parse_tlv(payload: str) -> tuple[dict[str, str], list[str], bool]:
    """Parse EMVCo TLV. Returns (tags, duplicated tags, whether the whole string was consumed)."""
    idx, tags, duplicates = 0, {}, []
    while idx + 4 <= len(payload):
        tag, length = payload[idx: idx + 2], payload[idx + 2: idx + 4]
        if not (tag.isascii() and tag.isdigit() and length.isascii() and length.isdigit()):
            break
        end = idx + 4 + int(length)
        if end > len(payload):
            break
        if tag in tags:
            duplicates.append(tag)
        else:
            tags[tag] = payload[idx + 4: end]
        idx = end
    return tags, duplicates, idx == len(payload)


def crc16_ccitt_false(data: bytes) -> int:
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def is_emvco_payment_qr(payload: str) -> bool:
    """Detect BharatQR / EMVCo merchant-presented payloads (always start with 000201)."""
    if not payload.startswith("000201") or len(payload) < 24:
        return False
    tags, _, _ = _parse_tlv(payload)
    return any(t in tags for t in ("26", "27", "52", "53", "59", "63"))


def _parse_emvco(payload: str) -> tuple[PaymentIntentInfo, bool]:
    findings = _Findings()
    tags, duplicates, complete = _parse_tlv(payload)

    if not complete:
        findings.add("error", "malformed_tlv", "BharatQR data is truncated or malformed.")
    for tag in sorted(set(duplicates)):
        findings.add("error", "conflicting_parameter", f"BharatQR field {tag} appears more than once.", tag)

    if "63" not in tags:
        findings.add("error", "missing_crc", "BharatQR checksum is missing.", "63")
    else:
        expected = f"{crc16_ccitt_false(payload[:-4].encode('utf-8')):04X}"
        if not payload[:-4].endswith("6304") or payload[-4:].upper() != expected:
            findings.add(
                "error", "crc_mismatch",
                "BharatQR checksum does not match; the code is corrupted or was altered.", "63",
            )

    for tag, label in (("52", "merchant category code"), ("53", "currency"), ("59", "merchant name")):
        if tag not in tags:
            findings.add("error", "missing_field", f"Mandatory BharatQR field is missing: {label}.", tag)
    for tag, label in (("58", "country"), ("60", "merchant city")):
        if tag not in tags:
            findings.add("warning", "missing_field", f"BharatQR field is missing: {label}.", tag)

    currency = tags.get("53")
    if currency == "356":
        currency = "INR"
    elif currency is not None:
        findings.add("unsupported", "unsupported_currency", "Only INR BharatQR codes are supported.", "53")

    # Merchant account templates (26-51) are nested TLV; the UPI ID is whichever sub-field has '@'
    vpa = None
    for number in range(26, 52):
        sub, _, _ = _parse_tlv(tags.get(str(number), ""))
        vpa = vpa or next((v for v in sub.values() if "@" in v), None)
    if vpa:
        _check_vpa(vpa, findings)
    else:
        findings.add("warning", "no_upi_id", "BharatQR does not contain a UPI ID; card-network details were not assessed.")

    mc = tags.get("52")
    _check_merchant_code(mc, findings, "52")
    amount = _parse_amount(tags.get("54"), "am", "Amount", findings)

    info = PaymentIntentInfo(
        scheme="emvco_bharatqr",
        intent_action="bharatqr_pay",
        vpa=vpa,
        payee_name=tags.get("59"),
        amount=float(amount) if amount is not None else None,
        currency=currency,
        merchant_code=mc,
        is_merchant_code_present=_is_merchant_code(mc),
        raw_params=tags,
    )
    info.validation.findings = findings.items
    info.validation.structure_status = findings.status()  # type: ignore[assignment]
    return info, bool(duplicates)


# ---------------------------------------------------------------------------
# Suspicious-behaviour indicators
# ---------------------------------------------------------------------------

def _risk_indicators(info: PaymentIntentInfo, has_conflict: bool) -> list[RiskIndicator]:
    # Weights below 0.35 are cautions about ordinary-but-consequential requests (a mandate,
    # a large amount); 0.35 and above are reported as suspicious.
    out: list[RiskIndicator] = []

    def add(code: str, weight: float, message: str) -> None:
        out.append(RiskIndicator(code=code, weight=weight, message=message))

    handle = (info.vpa or "").split("@", 1)[0].lower()
    name, note = (info.payee_name or "").lower(), (info.transaction_note or "").lower()

    def bait_in(value: str) -> list[str]:
        compact = re.sub(r"[^a-z]", "", value)
        return [w for w in _BAIT_SUBSTRINGS if w in compact]

    payee_bait = sorted(set(bait_in(handle) + bait_in(name)))
    note_bait = sorted(set(bait_in(note)) - set(payee_bait))
    if payee_bait:
        add("bait_payee", 0.75, f"Suspicious bait keyword(s) in the payee name or UPI ID: {', '.join(payee_bait)}.")
    if note_bait:
        add("bait_note", 0.55, f"Payment note uses bait wording ({', '.join(note_bait)}) although this QR sends money.")

    official = sorted((_tokens(handle) | _tokens(name)) & _IMPERSONATION_TOKENS)
    if official:
        add(
            "official_identity_claim", 0.60,
            f"Payee presents itself as an official body or KYC service ({', '.join(official)}); this is unverified.",
        )

    brand = next((b for b in _BRAND_TOKENS if b in _tokens(name)), None)
    if brand and brand not in handle and not info.is_merchant_code_present:
        add(
            "payee_name_vpa_inconsistent", 0.60,
            f"Payee name mentions '{brand.upper()}' but the UPI ID does not, and no merchant code is present.",
        )

    if has_conflict:
        add("conflicting_parameters", 0.50, "Payment details contain conflicting duplicate values.")
    if any(f.code in ("unsafe_characters", "double_encoded_payee") for f in info.validation.findings):
        add("obfuscated_payload", 0.50, "Payment details contain hidden characters or repeated encoding.")

    if info.intent_action == "mandate":
        if info.mandate and info.mandate.is_recurring is False:
            add("one_time_mandate", 0.20, "Approving this authorises a one-time UPI mandate (a future debit).")
        else:
            add("autopay_mandate", 0.30, "Approving this authorises a UPI AutoPay mandate, which can debit you repeatedly.")
    elif info.intent_action == "collect":
        add("collect_request", 0.30, "This is a collect request: approving it sends money from your account.")

    if info.amount is not None and info.amount >= HIGH_AMOUNT_INR and not info.is_merchant_code_present:
        add("high_prefilled_amount", 0.30, f"High pre-filled amount (INR {info.amount:,.2f}) to a non-merchant UPI ID.")
    return out


def _action_summary(info: PaymentIntentInfo) -> str:
    target = info.payee_name or info.vpa or "an unnamed payee"
    amount = f"INR {info.amount:,.2f}" if info.amount is not None and info.currency == "INR" else "an amount you enter"
    if info.intent_action == "mandate":
        terms = info.mandate or MandateTerms()
        limit = "up to " if terms.amount_rule == "MAX" else ""
        when = (terms.recurrence or "unspecified frequency").lower()
        until = f", until {terms.valid_until}" if terms.valid_until else ""
        return f"Approving authorises '{target}' to debit {limit}{amount} ({when}{until})."
    if info.intent_action == "unknown":
        return "The payment action could not be interpreted."
    return f"Approving this request sends {amount} from your account to '{target}'."


def parse_payment_payload(payload: str) -> PaymentIntentInfo:
    """Parse, validate and risk-assess a UPI URI, payment-app deep link or BharatQR string."""
    stripped = (payload or "").strip()
    if is_emvco_payment_qr(stripped):
        info, has_conflict = _parse_emvco(stripped)
    else:
        info, has_conflict = _parse_upi_uri(stripped)

    info.risk_indicators = _risk_indicators(info, has_conflict)
    info.action_summary = _action_summary(info)
    # Legacy flat list, kept for existing consumers of `risk_flags`
    info.risk_flags = [i.message for i in info.risk_indicators]
    return info


def payment_risk_score(info: PaymentIntentInfo) -> Optional[float]:
    """
    Strongest indicator wins (indicators overlap, so they are not summed).
    Returns None when the payload is not a readable payment request and shows nothing
    suspicious: that is "not assessable", not "no risk".
    """
    score = max((i.weight for i in info.risk_indicators), default=0.0)
    if score == 0.0 and info.validation.structure_status in ("invalid", "unsupported"):
        return None
    return score
