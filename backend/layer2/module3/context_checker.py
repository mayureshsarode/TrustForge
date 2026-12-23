"""
context_checker.py
==================
PRISM | Layer 2 | Module 3: QR Context Check (Stage 4)
Compares what the accompanying message claims with what the QR actually does.

Only contradictions between a claim and the decoded payload raise the mismatch score.
Suspicious wording or payload traits on their own belong to qr_risk_score/url_risk_score.
When there is nothing to compare the score is None ("undetermined"), never zero.

This module reads English (plus common romanised Hindi). The pipeline first passes messages
through RLIM (layer2/shared/message_language.py) and names the texts that were translated or
could not be resolved. An unresolved text is "not assessed", never "consistent".
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from typing import Collection, Iterable, Optional

from layer2.module3.payload_classifier import is_ussd_forwarding
from layer2.module3.schemas import PayloadType, PaymentIntentInfo

# ---------------------------------------------------------------------------
# Claim vocabulary
# ---------------------------------------------------------------------------

_MONEY = r"(?:money|payment|amount|funds?|refund|cash\s?back|prize|reward|bonus|gift|rs\.?|inr|₹|rupees|paisa|paise)"

# The reader is told that money will come TO them
_RECEIVE_PATTERNS = [
    re.compile(p, re.I)
    for p in (
        r"\b(?:refund|reimbursement)\b(?!\s+polic)",
        r"\bcash\s?back\b",
        rf"\b(?:receive|get|claim|collect)\s+(?:(?:your|the|a|an|my|back|full|free|instant|this)\s+)*{_MONEY}(?!\s*\d[\d,]*\s*(?:off|discount))",
        r"\bscan\b(?:\s+\S+){0,4}?\s+to\s+(?:receive|get|claim|accept)\b",
        r"\b(?:will\s+be|has\s+been|is|get)\s+credited\b",
        r"\b(?:you(?:'ve|\s+have)?\s+won|winner|lottery|jackpot|lucky\s+draw|prize\s+money)\b",
        r"\b(?:buyer\s+(?:will\s+)?pay|buyer\s+payment|advance\s+(?:payment\s+)?received|army\s+officer)\b",
        r"\b(?:paisa\s+milega|paise\s+milenge|refund\s+lene|inam|jeeta|prapt)\b",
    )
]
# Merchant promotions ("pay 500, get cashback") promise a reward for paying; that is
# not the same claim as "scan to receive your refund".
_PROMOTION_RE = re.compile(
    r"\bpay\b(?!\s+to\s+(?:receive|get|claim)).{0,60}\b(?:get|earn|win)\b.{0,30}\b(?:cash\s?back|rewards?|bonus|gift)\b", re.I
)
_KYC_PATTERNS = [
    re.compile(p, re.I)
    for p in (
        r"\b(?:e-?|re-?)?kyc\b",
        r"\b(?:pan|aadhaar|aadhar)\s+(?:card\s+)?(?:update|verification|link)",
        r"\bverify\s+(?:your\s+)?(?:bank\s+|upi\s+)?(?:account|identity)\b",
        r"\b(?:account|card|sim|upi|wallet)\b(?:\s+\S+){0,4}?\s+(?:blocked|suspended|frozen|deactivated)\b",
        r"\bshare\s+(?:the\s+|your\s+)?otp\b",
    )
]
_PAY_RE = re.compile(
    r"\b(?:pay|paying|payable|payment\s+(?:of|to|for)|send|transfer|scan\s*(?:&|and|n)\s*pay|bill|invoice|donate)\b", re.I
)
_AUTOPAY_RE = re.compile(r"\b(?:auto\s?-?pay|mandate|subscription|recurring|emi|sip|standing\s+instruction)\b", re.I)
_ONE_TIME_RE = re.compile(r"\b(?:one[\s-]?time|single)\s+(?:payment|charge|fee)\b", re.I)
_CALL_FORWARD_RE = re.compile(r"\b(?:call\s+)?(?:forward|divert)(?:ing)?\b", re.I)

# ---------------------------------------------------------------------------
# Negation: "never scan a QR to receive a refund" is advice, not a claim
# ---------------------------------------------------------------------------

_NEGATED_ACTION_RE = re.compile(
    r"\b(?:never|do\s+not|don'?t|does\s+not|doesn'?t|cannot|can'?t|can\s+not|will\s+not|won'?t|should\s+not|shouldn'?t|"
    r"must\s+not|no\s+need\s+to|need\s+not|avoid|not\s+required\s+to)\s+(?:\S+\s+){0,3}?"
    r"(?:scan(?:ning)?|pay(?:ing)?|enter(?:ing)?|us(?:e|ing)|send(?:ing)?|approv(?:e|ing)|receive|receiving|get|claim|"
    r"credit|share|sharing|give|trust|ask(?:s|ed)?|request)\b",
    re.I,
)
_NEGATED_NOUN_RE = re.compile(r"\b(?:no|non|not)[\s-]+(?:refund|cash\s?back|kyc)\w*|\b(?:refund|cash\s?back)s?\s+(?:is\s+|are\s+)?not\b", re.I)
_WARNING_RE = re.compile(
    r"\b(?:beware|be\s+careful|watch\s+out|scam\s+alert|fraud\s+alert)\b"
    r"|\b(?:fake|fraudulent)\s+(?:\w+\s+){0,2}(?:refund|cash\s?back|kyc|lottery|prize|qr)"
    r"|\b(?:refund|cash\s?back|kyc|lottery|qr)\s+(?:scams?|frauds?)\b",
    re.I,
)
# "To receive a refund, never scan a QR": the purpose belongs to the negated instruction
_FRONTED_PURPOSE_RE = re.compile(r"^\s*(?:(?:in\s+order\s+)?to|for)\b", re.I)
_ANY_NEGATION_RE = re.compile(r"\b(?:not|never|no|none|nobody|cannot|without|avoid)\b|n['’]t\b", re.I)
_REASSURANCE_RE = re.compile(r"\b(?:do\s+not|don['’]?t|no\s+need\s+to)\s+(?:worry|hesitate|delay|miss|panic)\b", re.I)
_CONTINUES_RE = re.compile(r"^\s*(?:or|nor|and|to|even|in\s+order)\b", re.I)

# ---------------------------------------------------------------------------
# Entities
# ---------------------------------------------------------------------------

# Organisation -> (aliases in text, official registrable domains)
_ORGANISATIONS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "sebi": (("sebi",), ("sebi.gov.in",)),
    "rbi": (("rbi", "reserve bank"), ("rbi.org.in",)),
    "sbi": (("sbi", "state bank", "yono"), ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in", "sbimf.com", "sbisec.co.in")),
    "hdfc": (("hdfc",), ("hdfcbank.com", "hdfc.bank.in", "hdfcsec.com", "hdfcfund.com", "hdfcergo.com")),
    "icici": (("icici",), ("icicibank.com", "icici.bank.in", "icicidirect.com", "icicipruamc.com", "icicilombard.com")),
    "axis": (("axis bank", "axisbank"), ("axisbank.com", "axis.bank.in", "axismf.com")),
    "kotak": (("kotak",), ("kotak.com", "kotak.bank.in", "kotakmf.com")),
    "zerodha": (("zerodha",), ("zerodha.com",)),
    "groww": (("groww",), ("groww.in",)),
    "upstox": (("upstox",), ("upstox.com",)),
    "angelone": (("angel one", "angelone"), ("angelone.in",)),
    "npci": (("npci",), ("npci.org.in", "bhimupi.org.in")),
    "income tax": (("income tax", "incometax"), ("incometax.gov.in",)),
    "epfo": (("epfo",), ("epfindia.gov.in",)),
    "lic": (("lic", "life insurance corporation"), ("licindia.in",)),
    "uidai": (("uidai",), ("uidai.gov.in",)),
    "paytm": (("paytm",), ("paytm.com", "paytmmoney.com")),
    "phonepe": (("phonepe",), ("phonepe.com",)),
}
# "via PhonePe", "from your HDFC account": a payment method, not the claimed payee
_METHOD_PREFIX = r"(?:via|using|with|through|from|on|by|any|or|/)\s+(?:your\s+|my\s+|the\s+)?"
_METHOD_SUFFIX = r"(?:\s*/|\s+(?:upi|app|accepted)\b|\s+(?:(?:credit|debit)\s+)?cards?\s+accepted\b)"
_PAYMENT_APPS = {"paytm", "phonepe"}

_AMOUNT_RE = re.compile(
    r"(?:(?:\brs\.?|\binr|₹)\s*(?P<a>\d[\d,]*(?:\.\d{1,2})?)|(?<![\d.])(?P<b>\d[\d,]*(?:\.\d{1,2})?)\s*(?:rupees|/-|rs\b|inr\b))"
    r"(?:\s*(?P<unit>lakhs?|lacs?|crores?|k)\b)?",
    re.I,
)
_TOTAL_RE = re.compile(r"\b(?:total|amount\s+due|net\s+payable)\b", re.I)
_UNRELATED_AMOUNT_RE = re.compile(r"\b(?:balance|save|discount|off|up\s?to|worth|limit|mrp)\b", re.I)
_VPA_IN_TEXT_RE = re.compile(r"(?<![\w.])[A-Za-z0-9][\w.\-]{1,}@[A-Za-z][A-Za-z0-9]{1,}(?![\w.]*\.\w|\w)")

_PAYEE_RES = (
    re.compile(r"\b(?:[Pp]ay(?:ment)?|PAY|[Ss]end|[Tt]ransfer)\b[^.\n]{0,40}?\b(?:to|TO)\s+(?P<n>[A-Z][\w&'’\-]*(?:\s+[A-Z&][\w&'’\-]*){0,4})"),
    re.compile(r"\b(?:[Pp]ay)\s+(?P<n>[A-Z][\w&'’\-]*(?:\s+[A-Z&][\w&'’\-]*){0,4})"),
    re.compile(r"\b(?:[Pp]ayee|[Mm]erchant|[Bb]eneficiary)(?:\s+[Nn]ame)?\s*[:\-]\s*(?P<n>[A-Z][\w&'’\-]*(?:\s+[A-Z&][\w&'’\-]*){0,4})"),
)
_NEXT_PAYEE_RE = re.compile(r"\b(?:to|TO)\s+(?P<n>[A-Z][\w&'’\-]*(?:\s+[A-Z&][\w&'’\-]*){0,4})")
_NOT_A_NAME = {
    "rs", "inr", "this", "the", "your", "you", "me", "us", "my", "our", "qr", "upi", "now", "immediately", "urgent",
    "complete", "avoid", "activate", "receive", "get", "claim", "verify", "account", "bank", "merchant", "vpa", "id",
    "via", "using", "bill", "bills", "online", "securely", "here", "with", "for", "by", "today", "within", "before",
}
_GENERIC_NAME_WORDS = {
    "pvt", "private", "ltd", "limited", "llp", "store", "stores", "shop", "enterprises", "enterprise", "traders",
    "services", "service", "and", "the", "co", "company", "india", "mr", "mrs", "ms", "shri", "smt",
}


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

MESSAGE = "Message"
SCREENSHOT = "Screenshot text"


@dataclass
class ContextMatchResult:
    """score is None unless at least one claim could be compared with the payload."""

    score: Optional[float]
    status: str
    reasons: list[str] = field(default_factory=list)


class _Comparison:
    """Collects the outcome of each check for one source of text."""

    def __init__(self) -> None:
        self.score = 0.0
        self.compared = False
        self.ambiguous = False
        self.reasons: list[str] = []

    def agree(self) -> None:
        self.compared = True

    def contradict(self, score: float, reason: str) -> None:
        self.compared = True
        self.score = max(self.score, score)
        self.reasons.append(reason)

    def unclear(self, reason: str) -> None:
        self.ambiguous = True
        self.reasons.append(reason)


# ---------------------------------------------------------------------------
# Text interpretation
# ---------------------------------------------------------------------------

def _asserted_clauses(text: str, *, translated: bool = False) -> tuple[list[str], bool]:
    """
    Split text into clauses and drop negated ones and scam-prevention warnings.
    A negation only covers its own clause plus clauses that grammatically continue it
    ("never scan, or enter your PIN, to receive money"), so "Don't worry, scan to get
    your refund" is still read as a claim.

    Also returns whether the scope of a negation was unclear. Translation can move or reword a
    negation, so in translated text a claim sharing a sentence with one is left out as unclear.
    """
    kept: list[str] = []
    unclear = False
    for sentence in re.split(r"(?<!\brs)(?<!\binr)[.!?](?=\s|$)|[\n;।|]+", text or "", flags=re.I):
        negated = False
        asserted: list[str] = []
        for clause in re.split(r",(?!\d)|\bbut\b|\binstead\b|\s[-–—]\s", sentence, flags=re.I):
            if not clause.strip():
                continue
            if _NEGATED_ACTION_RE.search(clause) or _NEGATED_NOUN_RE.search(clause) or _WARNING_RE.search(clause):
                negated = True
                if asserted and _FRONTED_PURPOSE_RE.match(asserted[-1]):
                    asserted.pop()
            elif not (negated and _CONTINUES_RE.match(clause)):
                negated = False
            if not negated:
                asserted.append(clause.strip())
        if translated and _ANY_NEGATION_RE.search(_REASSURANCE_RE.sub(" ", sentence)):
            certain = [c for c in asserted if not _matches((*_RECEIVE_PATTERNS, *_KYC_PATTERNS), [c])]
            unclear = unclear or len(certain) < len(asserted)
            asserted = certain
        kept.extend(asserted)
    return kept, unclear


def _matches(patterns: Iterable[re.Pattern], clauses: list[str]) -> bool:
    return any(p.search(c) for c in clauses for p in patterns)


def _claimed_amounts(clauses: list[str]) -> tuple[list[float], list[float]]:
    """Return (every amount mentioned, the stated total or else amounts to pay or else all)."""
    factors = {"k": 1e3, "l": 1e5, "c": 1e7}
    everything: list[float] = []
    payment: list[float] = []
    totals: list[float] = []
    for clause in clauses:
        if _UNRELATED_AMOUNT_RE.search(clause):
            continue
        for m in _AMOUNT_RE.finditer(clause):
            value = float((m.group("a") or m.group("b")).replace(",", ""))
            value *= factors.get((m.group("unit") or " ")[0].lower(), 1)
            everything.append(value)
            if _TOTAL_RE.search(clause):
                totals.append(value)
            if re.search(r"\b(?:pay|send|transfer)\b", clause, re.I):
                payment.append(value)
    return sorted(set(everything)), sorted(set(totals or payment or everything))


def _claimed_organisations(clauses: list[str], *, for_payment: bool) -> list[str]:
    found: list[str] = []
    for name, (aliases, _) in _ORGANISATIONS.items():
        for alias in aliases:
            pattern = rf"\b{re.escape(alias)}\b"
            for clause in clauses:
                if not re.search(pattern, clause, re.I):
                    continue
                as_method = re.search(_METHOD_PREFIX + pattern, clause, re.I) or re.search(
                    pattern + _METHOD_SUFFIX, clause, re.I
                )
                if for_payment and (as_method or name in _PAYMENT_APPS):
                    continue
                found.append(name)
    return list(dict.fromkeys(found))


def _claimed_payees(clauses: list[str]) -> list[str]:
    """Capitalised payee names in payment instructions (all-capitals text is too ambiguous)."""
    found: list[str] = []
    for clause in clauses:
        if clause.isupper():
            continue
        matches = [m for m in (p.search(clause) for p in _PAYEE_RES) if m]
        if matches:
            matches += _NEXT_PAYEE_RE.finditer(clause, matches[0].end())
        for m in matches:
            words: list[str] = []
            for word in m.group("n").split():
                if word.lower() in _NOT_A_NAME:
                    break
                words.append(word)
            if words:
                found.append(" ".join(words))
    return list(dict.fromkeys(found))


def _names_agree(claimed: str, info: PaymentIntentInfo) -> bool:
    def words(value: str) -> set[str]:
        return {w for w in re.split(r"[^a-z0-9]+", value.lower()) if w}

    payee, handle = info.payee_name or "", (info.vpa or "").split("@")[0]
    left, right = words(claimed), words(payee)
    core_left, core_right = left - _GENERIC_NAME_WORDS or left, right - _GENERIC_NAME_WORDS or right
    if core_left & (core_right | words(handle)):
        return True
    a, b = "".join(sorted(core_left)), "".join(sorted(core_right))
    compact, compact_handle = re.sub(r"[^a-z0-9]", "", claimed.lower()), re.sub(r"[^a-z0-9]", "", handle.lower())
    return (
        difflib.SequenceMatcher(None, a, b).ratio() >= 0.75
        or (len(compact) >= 4 and compact in compact_handle)
    )


# ---------------------------------------------------------------------------
# Comparisons
# ---------------------------------------------------------------------------

def _compare_payment(info: PaymentIntentInfo, clauses: list[str], out: _Comparison, *, translated: bool = False) -> None:
    receives = _matches(_RECEIVE_PATTERNS, clauses)
    promotion = any(_PROMOTION_RE.search(c) for c in clauses)
    kyc = _matches(_KYC_PATTERNS, clauses)
    pays = _matches([_PAY_RE], clauses)
    target = f" to '{info.vpa}'" if info.vpa else ""

    if info.intent_action == "unknown":
        return  # nothing reliable to compare against

    # Direction of money
    if receives and promotion:
        out.unclear("The message mentions a cashback or reward for paying; this QR only sends money.")
    elif receives:
        out.contradict(
            0.92,
            "CRITICAL MISMATCH: the message promises money to you (refund, credit or prize), but this QR is a "
            f"'{info.intent_action}' request that would send money from your account{target}.",
        )
    elif kyc and not pays:
        out.contradict(0.82, f"The message is about KYC or account verification, but this QR is a payment request{target}.")
    elif pays:
        out.agree()

    # One-off payment versus mandate
    if info.intent_action == "mandate":
        if _matches([_AUTOPAY_RE], clauses):
            out.agree()
        elif _matches([_ONE_TIME_RE], clauses) or pays or receives or kyc:
            recurring = not (info.mandate and info.mandate.is_recurring is False)
            out.contradict(
                0.75 if recurring else 0.50,
                "The message does not mention a mandate, but approving this QR authorises "
                + ("AutoPay debits that can repeat." if recurring else "a UPI mandate (a future debit)."),
            )

    stated_vpas = {v.lower() for c in clauses for v in _VPA_IN_TEXT_RE.findall(c)}
    payees = _claimed_payees(clauses)
    several_payees = len(stated_vpas) > 1 or len(payees) > 1

    # Amount, in both directions. With several amounts or payees, only a clear association counts.
    mentioned, amounts = _claimed_amounts(clauses)
    if amounts and info.amount is not None:
        matches_other = any(abs(a - info.amount) < 1 for a in mentioned)
        if len(amounts) > 1 or (several_payees and len(mentioned) > 1):
            listed = ", ".join(f"INR {a:,.2f}" for a in mentioned[:4])
            out.unclear(f"The message mentions several amounts ({listed}); it is not clear which one this QR is for.")
        elif abs(amounts[0] - info.amount) < 1:
            out.agree()
        elif matches_other:
            out.unclear(f"The QR amount of INR {info.amount:,.2f} appears in the message, but not clearly as the amount to pay.")
        else:
            claimed = amounts[0]
            much_higher = info.amount > claimed * 1.15 and info.amount - claimed >= 50
            out.contradict(
                0.90 if much_higher else 0.60,
                f"Amount mismatch: the message says INR {claimed:,.2f}, but the QR requests INR {info.amount:,.2f}.",
            )
    elif len(amounts) == 1 and info.min_amount is not None and info.min_amount > amounts[0] + 1:
        out.contradict(
            0.75, f"Amount mismatch: the message says INR {amounts[0]:,.2f}, but the QR requires at least INR {info.min_amount:,.2f}."
        )

    # Beneficiary
    organisations = _claimed_organisations(clauses, for_payment=True)
    if stated_vpas and info.vpa:
        if info.vpa.lower() in stated_vpas and len(stated_vpas) > 1:
            out.unclear("The message gives several UPI IDs; it is not clear which payment this QR is for.")
        elif info.vpa.lower() in stated_vpas:
            out.agree()
        else:
            out.contradict(0.80, f"Beneficiary mismatch: the message gives a different UPI ID from the QR ('{info.vpa}').")
    # Only the handle and name count: "@okhdfcbank" shows who hosts the ID, not who owns it
    identity = re.sub(r"[^a-z0-9]", "", f"{(info.vpa or '').split('@')[0]}{info.payee_name or ''}".lower())
    if organisations and identity:
        if any(o.replace(" ", "") in identity for o in organisations):
            out.agree()
        else:
            out.contradict(
                0.75,
                f"Beneficiary mismatch: the message refers to {', '.join(o.upper() for o in organisations)}, "
                f"but the QR pays '{info.payee_name or info.vpa}'.",
            )
    elif len(payees) > 1:
        out.unclear("The message names several payees; it is not clear which payment this QR is for.")
    elif payees and (info.payee_name or info.vpa):
        payee = payees[0]
        if _names_agree(payee, info):
            out.agree()
        elif translated:
            out.unclear("The payee name in the translated message could not be compared reliably with the QR.")
        elif info.payee_name:
            out.contradict(
                0.60, f"Beneficiary mismatch: the message says to pay '{payee}', but the QR names '{info.payee_name}'."
            )


def _compare_url(destinations: list[Optional[str]], clauses: list[str], out: _Comparison) -> None:
    """`destinations` are final registrable domains; None marks one that is not known."""
    organisations = _claimed_organisations(clauses, for_payment=False)
    if not organisations or not destinations:
        return
    if None in destinations:
        out.unclear(
            f"The message refers to {', '.join(o.upper() for o in organisations)}, but the link hides its real destination."
        )
        return
    official = {d for o in organisations for d in _ORGANISATIONS[o][1]}
    for domain in destinations:
        if domain in official:
            out.agree()
        else:
            out.contradict(
                0.75,
                f"The message refers to {', '.join(o.upper() for o in organisations)}, "
                f"but the QR leads to '{domain}', which is not its official website.",
            )


def evaluate_context_match(
    raw_payload: str,
    payload_type: PayloadType,
    payment_intent: Optional[PaymentIntentInfo] = None,
    *,
    context_text: str = "",
    ocr_text: str = "",
    destinations: Optional[list[Optional[str]]] = None,
    translated: Collection[str] = (),
    unresolved: Collection[str] = (),
) -> ContextMatchResult:
    """
    Compare a decoded payload with the user's text and the screenshot text, separately.
    `translated` and `unresolved` name the sources (MESSAGE, SCREENSHOT) whose text is an
    English translation, or whose language could not be resolved.
    """
    ussd = payload_type == "phone" and is_ussd_forwarding(raw_payload)
    comparable = ussd or payload_type == "url" or (payload_type == "payment_intent" and payment_intent is not None)
    if not comparable:
        return ContextMatchResult(None, "not_applicable")

    results: list[tuple[str, _Comparison]] = []
    for origin, text in ((MESSAGE, context_text), (SCREENSHOT, ocr_text)):
        if origin in unresolved:
            continue
        clauses, unclear_negation = _asserted_clauses(text, translated=origin in translated)
        if not clauses and not unclear_negation:
            continue
        out = _Comparison()
        if unclear_negation:
            out.unclear("The message contains a warning or negation whose scope is unclear after translation.")
        if not clauses:
            pass
        elif ussd:
            if _matches([_CALL_FORWARD_RE], clauses):
                out.agree()
            else:
                out.contradict(
                    0.95,
                    "CRITICAL: the QR dials a call-forwarding code, which the message does not mention. "
                    "Such codes are used to divert bank OTP calls.",
                )
        elif payload_type == "url":
            _compare_url(destinations or [], clauses, out)
        else:
            _compare_payment(payment_intent, clauses, out, translated=origin in translated)  # type: ignore[arg-type]
        results.append((origin, out))

    reasons = [f"[{origin}] {r}" for origin, out in results for r in out.reasons]
    reasons += [f"[{o}] Not assessed: the language could not be interpreted reliably." for o in (MESSAGE, SCREENSHOT) if o in unresolved]
    score = max((out.score for _, out in results), default=0.0)
    if score > 0:
        return ContextMatchResult(round(score, 4), "contradiction", reasons)
    # An unread message cannot be called consistent. Unread screenshot text only matters
    # when there was no message to compare.
    if MESSAGE in unresolved or (SCREENSHOT in unresolved and not any(out.compared for _, out in results)):
        return ContextMatchResult(None, "not_assessed", reasons)
    if any(out.ambiguous for _, out in results):
        return ContextMatchResult(None, "ambiguous", reasons)
    if any(out.compared for _, out in results):
        return ContextMatchResult(0.0, "consistent", reasons)
    return ContextMatchResult(None, "insufficient_context")


def evaluate_qr_context_mismatch(
    raw_payload: str,
    payload_type: PayloadType,
    payment_intent: Optional[PaymentIntentInfo],
    context_text: str = "",
    ocr_text: str = "",
) -> tuple[float, list[str]]:
    """
    Compatibility wrapper returning (score, reasons). It cannot express "undetermined"
    (reported as 0.0); new code should call evaluate_context_match.
    """
    destinations: Optional[list[Optional[str]]] = None
    if payload_type == "url":
        from layer2.module3.url_analyzer import evaluate_url_static

        static = evaluate_url_static(raw_payload)
        destinations = [None if static.is_shortener else static.effective_domain]
    result = evaluate_context_match(
        raw_payload, payload_type, payment_intent,
        context_text=context_text, ocr_text=ocr_text, destinations=destinations,
    )
    return result.score or 0.0, result.reasons
