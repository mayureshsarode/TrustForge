"""
Rule-based financial scam detection for English text (regional text is translated by RLIM first).

Each rule is a visible sign of a scam, found per clause so the evidence can be quoted. A clause
that warns ("never share your OTP") is not a request. Signs are combined into scam types; a
message can have several. The score is an indicator built from these rules, not a probability,
and finding nothing only means that no known pattern matched.
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from layer2.shared.scam_regional import find_regional_signs
from layer2.shared.url_intelligence import TRUSTED_DOMAIN_SET

CONTACTS_PATH = Path(__file__).with_name("official_contacts.json")

SCAM_TYPES = {
    "fake_kyc": "Fake KYC request",
    "investment_scam": "Investment scam",
    "phishing_link": "Phishing link",
    "fake_customer_care": "Fake customer care",
    "qr_payment_scam": "QR / UPI payment scam",
    "credential_theft": "OTP, PIN or password theft",
    "remote_access": "Remote access app scam",
    "authority_threat": "Fake police or government threat",
    "prize_scam": "Prize or lottery scam",
    "job_scam": "Job or task scam",
    "loan_scam": "Loan or advance fee scam",
    "impersonation": "Family or friend impersonation",
    "utility_scam": "Fake bill or disconnection notice",
    "social_engineering": "Social engineering",
}

_MONEY = r"(?:rs\.?|inr|₹|rupees?|\$)\s*[\d,]+|[\d,]+\s*(?:rs\b|rupees?|lakhs?|crores?|/-)"
_SECRET = r"(?:otp|one[- ]?time (?:password|code|pin)|(?:upi|atm|card|m)?[- ]?pin\b|cvv|passwords?|passcode|verification code|\d+[- ]digit (?:\w+ )?(?:code|number|pin)|code (?:that )?you (?:just )?(?:received|got)|expiry date|(?:debit|credit) ?card (?:number|details)|card (?:number|details)|net ?banking (?:id|details|password)|bank(?:ing)? details|account details)"

# id: (label shown to the user, pattern)
SIGNS: dict[str, tuple[str, str]] = {
    "asks_secret": ("Asks for an OTP, PIN, password or card details",
        rf"\b(?:share|send|tell|give|provide|enter|submit|forward|confirm|read(?: out)?|speak|say|message|type|need|require|reply with|verify)\b.{{0,45}}\b{_SECRET}|{_SECRET}.{{0,25}}\b(?:to me|to us)\b|what(?:'s| is) (?:the|your) {_SECRET}"),
    "kyc": ("Mentions KYC or identity documents", r"\be?-?kyc\b|\b(?:pan|aadhaa?r)(?: ?card)?\b.{0,30}\b(?:link|updat|verif|expir|suspend|block)"),
    "account_threat": ("Threatens to block or close an account or service",
        r"\b(?:account|a/c|card|sim|number|wallet|upi|net ?banking|service|kyc|yono|access)\b.{0,45}\b(?:block|suspend|fr[eo]ez|deactivat|clos(?:ed|ure)|terminat|expir|restrict|on hold|disabled|lock(?:ed)?\b)|\blos(?:e|ing) (?:access to )?(?:your|the) (?:\w+ )?account|\b(?:block|suspend|deactivat|freez)\w*\b.{0,30}\b(?:account|card|sim|wallet|number)"),
    "urgency": ("Creates pressure to act quickly",
        r"\b(?:urgent(?:ly)?|immediate(?:ly)?|right now|at once|asap|act (?:now|fast)|(?<!no )(?<!any )hurry|last (?:chance|warning|day)|final (?:notice|warning)|expires? (?:today|soon|in)|only today|limited (?:time|slots?|seats?|offer)|(?:within|in(?: the)? next) \d+ ?(?:min|hour|hr|day)|(?:today|tonight|before \d+)\b.{0,15}\b(?:block|disconnect|expire|only)|by tonight|before midnight|tonight)"),
    "guaranteed_returns": ("Promises guaranteed or unrealistic returns",
        r"\b(?:guarante\w+|assured|fixed|sure[- ]?shot|risk[- ]?free|100%|confirmed|no[- ]risk)\b.{0,40}\b(?:returns?|profits?|income|gains?|earnings?)|\b(?:returns?|profits?|income)\b.{0,20}\b(?:guarante\w+|assured)|\b(?:double[sd]?|triple[sd]?|multipl(?:y|ies)|10x|5x|3x)\b.{0,25}\b(?:money|investment|capital|amount|funds?|bitcoins?|btc|crypto|deposit|savings)|\b(?:returns?|profits?)\b.{0,25}\b(?:every day|each day|a day|daily)|\b(?:zero|without(?: any)?) risk\b|\b\d{1,4}\s?%\s?(?:\w+\s){0,2}?(?:daily|weekly|monthly|per (?:day|week|month)|in \d+ days)|\b\d{2,4}\s?%\s?(?:daily |weekly |monthly |profit |guaranteed )?(?:returns?|profits?)\b"),
    "investment": ("Offers an investment or trading opportunity",
        r"\b(?:invest\w*|trading|stock tips?|share market|ipo|crypto\w*|bitcoin|forex|demat|intraday|multibagger|mutual fund)\b"),
    "group_invite": ("Moves you to a WhatsApp or Telegram group", r"\b(?:join|add(?:ed)?|contact|message|dm)\b.{0,45}\b(?:whats ?app|telegram|vip|t\.me|channel)\b|wa\.me/|t\.me/"),
    "refund_action": ("Asks you to scan, approve or enter a PIN to receive money",
        r"\b(?:scan|approve|accept|enter|click|pay|tap)\b.{0,60}\b(?:receive|get|claim|collect|credit(?:ed)?)\b.{0,40}\b(?:refund|cashback|money|payment|amount|reward|rs|₹|\d)|\b(?:refund|cashback|reward|money|payment|amount)\b.{0,60}\b(?:scan|enter (?:your )?(?:upi )?pin|approve|accept the request)|\b(?:scan|pin)\b.{0,30}\b(?:for|to)\b.{0,15}\b(?:refund|cashback)"),
    "prize": ("Says you won a prize or reward you did not enter for",
        r"\b(?:you(?:'ve| have)? (?:been )?(?:won|selected|chosen)|winner|lottery|lucky (?:draw|winner)|jackpot|prize|kbc|congratulations?.{0,30}(?:won|win|selected))\b"),
    "remote_app": ("Asks you to install an app or share your screen",
        r"\b(?:any ?desk|team ?viewer|quick ?support|rust ?desk|screen[- ]?shar\w+|share (?:your )?screen)\b|\.apk\b|\b(?:install|download)\b.{0,40}\b(?:app|application|software|support)\b"),
    "fee": ("Asks for a fee before you receive something",
        r"\b(?:pay|deposit|transfer|send|remit)\b.{0,50}\b(?:fees?|charges?|security deposit|tax|gst|customs|duty|fine|penalty|token|advance|refundable|registration|processing|insurance|clearance)\b|\b(?:processing|registration|clearance|customs|advance|verification|joining) (?:fees?|charges?|payment)\b|\b(?:pay|send|transfer|deposit)\b.{0,50}\bto (?:release|claim|receive) (?:it|the|your)\b"),
    "authority": ("Claims to be police, a court or a government body",
        r"\b(?:police|cbi|customs|narcotics|ncb|enforcement directorate|income tax (?:department|officer)|rbi|trai|cyber ?(?:cell|crime)|supreme court|court|magistrate)\b"),
    "legal_threat": ("Threatens arrest or legal action",
        r"\b(?:arrest\w*|legal action|warrant|fir\b|jail|prosecut\w+|money laundering|illegal (?:parcel|activity|transaction)|case (?:has been |is )?(?:filed|registered)|summons?)\b"),
    "secrecy": ("Tells you to keep it secret or stay on the call",
        r"\b(?:do not|don't|dont|never)\b.{0,15}\b(?:tell|inform|disconnect|hang up|cut the call|contact (?:the )?(?:bank|police|family)|discuss)|\bkeep (?:this|it) (?:secret|confidential|between us)|\b(?:stay|remain) on (?:the |this )?(?:video )?(?:call|line)"),
    "job": ("Offers easy work or unusually high pay",
        r"\b(?:part[- ]?time|work from home|wfh|online|data entry|home[- ]?based)\b.{0,25}\b(?:job|work|task|income|earning)|\blik(?:e|ing) (?:youtube )?videos?\b|\b(?:earn|salary|income)\b.{0,25}(?:" + _MONEY + r").{0,20}\b(?:daily|per day|a day|every ?day|each day|weekly|from home|at home|(?:for|per) (?:each|every|a) (?:review|task|video|like))|\b(?:sitting at|from|at) home\b.{0,40}\b(?:earn|income)|\b(?:rat(?:e|ing)|review(?:ing)?|lik(?:e|ing))\b.{0,40}\b(?:hotels?|restaurants?|products?|videos?|movies?)\b.{0,60}\b(?:earn|get|paid)\b|\b(?:complete|simple|prepaid) tasks?\b|\b(?:government|govt\.?) job\b.{0,30}\b(?:guarante\w+|sure|confirmed|fixed)"),
    "job_offer": ("Offers you a job", r"\boffer letter\b|\b(?:job|placement|vacancy|resume|cv)\b.{0,60}\b(?:selected|shortlisted|confirmed|ready)"),
    "loan": ("Offers a quick loan", r"\b(?:instant|pre-?approved|personal|quick|easy|urgent)\b.{0,15}\bloans?\b|\bloans?\b.{0,40}\b(?:approved|without (?:documents?|cibil)|no documents?|sanctioned)"),
    "care": ("Presents itself as customer care or bank support",
        r"\b(?:customer (?:care|support|service)|help ?line|help ?desk|support (?:team|number|executive|agent)|toll[- ]?free|bank (?:manager|officer|executive|representative))\b|\bcalling from\b.{0,30}\b(?:bank|sbi|hdfc|icici|axis|paytm|phonepe|google pay|gpay|amazon|flipkart)\b"),
    "call_us": ("Asks you to call a number", r"\b(?:call|contact|dial|whats ?app|ring|reach)\b.{0,50}(?:\+?\d[\d \-]{7,}\d)"),
    "family": ("Claims to be a relative or friend on a new number",
        r"\b(?:my|this is my|saved?)\b.{0,15}\bnew (?:number|phone|sim)|\b(?:hi|hey|hello)\s*,?\s*(?:mum|mom|dad|papa|mummy|uncle|aunty)\b|\b(?:phone|mobile) (?:is |got |was )?(?:lost|broken|stolen|damaged)|\b(?:accident|hospital|emergency)\b.{0,50}\b(?:money|pay|send|transfer|need)|\bI(?:\'ve| have)? (?:lost|broke) my (?:phone|mobile)|\bI(?:\'ve| have)? (?:had|been in|met with) an accident"),
    "pay_request": ("Asks you to send money",
        rf"\b(?:pay|send|transfer|deposit|remit|need)\b.{{0,40}}(?:{_MONEY}|\bmoney\b|\bamount\b|\bfunds?\b)|\b(?:send|transfer|deposit)\b.{{0,15}}\b\d{{4,6}}\b"),
    "utility": ("Threatens to cut electricity, gas or another utility",
        r"\b(?:electricity|power|gas|water|broadband|fastag)\b.{0,50}\b(?:disconnect\w*|cut|stopp?ed|block\w*|suspend\w*)|\bprevious month(?:'s)? bill\b"),
    "mistaken_transfer": ("Says money came to you by mistake",
        r"\b(?:by mistake|mistakenly|accident(?:al)?ly|wrongly|in error)\b.{0,80}\b(?:account|sent|send|transfer\w*|credited|rupees|rs)\b|\b(?:sent|send|transfer\w*|credited|gone|came|come)\b.{0,60}\b(?:by mistake|mistakenly|accident(?:al)?ly|wrongly|in error)\b"),
    "send_back": ("Asks you to send money back", r"\b(?:return|send|transfer|give|pay)\b.{0,25}\b(?:it|back|money|amount)\b"),
    "delivery": ("Says a parcel, fine or payment is stuck",
        r"\b(?:parcel|package|courier|shipment|delivery)\b.{0,60}\b(?:held|stuck|on hold|failed|incomplete|wrong|incorrect|missed|return(?:ed)?|stopped|detained|seized|illegal|unable)|\bgift (?:parcel|package|box)\b|\b(?:e-?)?challan\b.{0,30}\b(?:pending|due|outstanding|unpaid)|\b(?:payment|billing) (?:has )?(?:failed|declined)"),
    "advance_sale": ("Offers a sale by someone you cannot meet",
        r"\b(?:army|military|navy|cisf|crpf) (?:officer|man|jawan|person\w*|courier)\b|\b(?:being |got )transferred\b.{0,40}\bsell"),
    "remote_tool": ("Names an app that lets others control your phone", r"\b(?:any ?desk|team ?viewer|quick ?support|rust ?desk|screen[- ]?shar\w+|share (?:your |the )?screen)\b|\.apk\b"),
    "click_link": ("Pushes you to open a link", r"\b(?:click|tap|visit|open|follow|restore|unlock|re-?activate|activate|log ?in|update|verify|claim|apply|register|download|pay)\b.{0,80}(?:https?://|www\.|\b(?:link|url)\b|\b[a-z0-9\-]+\.(?:com|in|net|org|co|info|xyz|top|online|site|shop|click|live|app|link)\b)"),
}
_SIGNS = {key: re.compile(pattern, re.I | re.S) for key, (_, pattern) in SIGNS.items()}

_CLAUSE = re.compile(r"(?<=[.!?;।])\s+|\n+|,\s+(?=(?:please|kindly|do|don'?t|never|click|call|share|send|scan|pay|update|verify|install|download|otherwise|or)\b)", re.I)
_NEGATED = re.compile(r"\b(?:never|do not|don'?t|does not|doesn'?t|will not|won'?t|should not|shouldn'?t|must not|no need to|not to|avoid|beware of|nobody|no one|no bank)\b", re.I)
# "Digital arrest is fake" warns about scams; a ride PIN is meant to be shared with the driver
_ADVICE = re.compile(r"\b(?:is|are) (?:a |an )?(?:fake|fraud|scam|hoax|false)\b|\b(?:beware of|report (?:fraud|suspicious)|(?:police|safety) advisory)\b|\b(?:otp|pin)\b.{0,20}\bwith (?:the|your) (?:driver|captain)\b", re.I)
_CONDITIONAL = re.compile(r"\b(?:if|unless|in case)\b[^.]{0,20}\b(?:not|don'?t)\b", re.I)
# A warning turns these signs off; the others ("your account is blocked") are not requests
_REQUESTS = {"asks_secret", "refund_action", "remote_app", "fee", "pay_request", "click_link", "call_us", "group_invite", "remote_tool", "send_back"}
_PHONE = re.compile(r"(?<![\w.@/])(?:\+?91[\s\-]?)?(?:1[89]00[\s\-]?\d{2,4}[\s\-]?\d{3,4}|1[89]00[\s\-]?\d{4}|[6-9]\d{4}[\s\-]?\d{5}|0\d{2,4}[\s\-]\d{6,8})(?![\w@])")
_TURN = re.compile(r"^\s*(?:\[[^\]]{1,40}\]\s*)?([^\W\d][\w .()'+\-]{0,28}?)\s*[:：]\s+(\S.*)$")
_URL = re.compile(r"(?:https?://|www\.)\S+", re.I)
_LINK = re.compile(r"https?://|www\.|\b[a-z0-9\-]+\.(?:com|in|net|org|co|info|xyz|top|online|site|shop|click|live|app|link)\b(?!\w)", re.I)

_HOST = re.compile(r"(?:https?://)?((?:[a-z0-9\-]+\.)+[a-z]{2,})(?=[/:?\s,.)]|$)", re.I)

STAGES = [
    ("contact", "Gains trust", {"care", "authority", "family"}),
    ("pretext", "Creates a problem or a reward", {"kyc", "account_threat", "legal_threat", "prize", "guaranteed_returns", "job", "loan", "utility", "investment", "delivery", "mistaken_transfer"}),
    ("action", "Gets you to do something", {"remote_app", "remote_tool", "click_link", "refund_action", "group_invite", "secrecy", "call_us"}),
    ("theft", "Takes your money or secrets", {"asks_secret", "pay_request", "fee", "send_back"}),
]


@lru_cache(maxsize=1)
def _official_contacts() -> dict[str, dict]:
    try:
        entries = json.loads(CONTACTS_PATH.read_text(encoding="utf-8"))["contacts"]
    except (OSError, ValueError, KeyError):
        return {}
    return {re.sub(r"\D", "", e["number"]): e for e in entries}


def _digits(number: str) -> str:
    digits = re.sub(r"\D", "", number)
    return digits[2:] if len(digits) == 12 and digits.startswith("91") else digits


def check_phone_numbers(text: str) -> list[dict[str, Any]]:
    """Compare numbers with the official list. A number that is not listed is unverified, not proven fake."""
    known, found = _official_contacts(), {}
    for match in _PHONE.finditer(text):
        entry = known.get(_digits(match.group()))
        found.setdefault(_digits(match.group()), {
            "number": match.group().strip(), "status": "official" if entry else "not_verified",
            "organisation": entry and entry["organisation"], "source": entry and entry["source"],
        })
    return list(found.values())[:10]


def _clauses(text: str) -> list[str]:
    return [c.strip() for c in _CLAUSE.split(text) if c and c.strip()]


def _only_official_links(text: str) -> bool:
    """Every address in the text belongs to a known bank, company or government site."""
    hosts = [re.sub(r"^www\.", "", h.lower()) for h in _HOST.findall(text)]
    return bool(hosts) and all(any(h == d or h.endswith("." + d) for d in TRUSTED_DOMAIN_SET) for h in hosts)


def is_safety_advice(text: str) -> bool:
    return bool(_ADVICE.search(text))


def _find(clause: str) -> set[str]:
    if is_safety_advice(clause):
        return set()
    prose = _URL.sub(" ", clause)  # words inside an address are judged by the URL analyzer
    found = {key for key, pattern in _SIGNS.items() if pattern.search(clause if key in ("click_link", "group_invite", "remote_tool") else prose)}
    negation = _NEGATED.search(clause)
    if negation and not _CONDITIONAL.search(clause):
        for key in found & _REQUESTS:
            match = _SIGNS[key].search(clause) or negation
            if negation.start() <= match.end() - 3:
                found.discard(key)
    if "secrecy" in found and re.search(_SECRET, clause, re.I):
        found.discard("secrecy")  # "do not tell anyone your OTP" is good advice
    return found


def _types(s: set[str], unverified_phone: bool, link: bool) -> dict[str, float]:
    """Scam types with a score each. One weak sign alone stays below the 0.35 reporting level."""
    has = lambda *keys: bool(s & set(keys))  # noqa: E731
    out: dict[str, float] = {}

    def add(name: str, base: float, *boosts: tuple[bool, float]) -> None:
        out[name] = min(0.97, base + sum(value for ok, value in boosts if ok))

    reach = link or unverified_phone or has("remote_app", "click_link", "call_us")
    if has("asks_secret"):
        add("credential_theft", 0.72, (has("urgency", "account_threat"), 0.12), (has("care", "authority", "kyc", "refund_action"), 0.10))
    if has("kyc"):
        add("fake_kyc", 0.25, (reach, 0.30), (has("account_threat") and (reach or has("urgency")), 0.22),
            (has("urgency"), 0.12), (has("asks_secret", "remote_app"), 0.25))
    if has("guaranteed_returns"):
        add("investment_scam", 0.62, (has("investment"), 0.12), (has("group_invite"), 0.14), (has("urgency", "pay_request", "fee"), 0.08))
    elif has("investment") and has("group_invite"):
        add("investment_scam", 0.52, (has("urgency"), 0.12), (has("pay_request", "fee"), 0.12))
    if has("care"):
        add("fake_customer_care", 0.12, (unverified_phone, 0.18), (has("asks_secret", "remote_app"), 0.45), (has("account_threat", "urgency"), 0.18), (has("refund_action"), 0.2))
    if has("refund_action"):
        add("qr_payment_scam", 0.74, (has("urgency"), 0.08), (has("asks_secret", "prize"), 0.10))
    if has("remote_app"):
        add("remote_access", 0.30, (has("care", "kyc", "account_threat", "authority"), 0.42), (has("asks_secret"), 0.15), (has("urgency"), 0.08), (has("remote_tool"), 0.25))
    if has("legal_threat"):
        add("authority_threat", 0.28, (has("authority"), 0.27), (has("pay_request", "fee", "asks_secret"), 0.25), (has("secrecy"), 0.25), (has("urgency"), 0.08))
    if has("authority") and has("secrecy"):
        add("authority_threat", max(0.66, out.get("authority_threat", 0.0)))
    if has("prize"):
        add("prize_scam", 0.38, (has("fee", "pay_request"), 0.35), (reach, 0.22), (has("asks_secret"), 0.25), (has("urgency"), 0.08))
    if has("job"):
        add("job_scam", 0.42, (has("fee", "pay_request"), 0.30), (has("group_invite"), 0.22), (reach, 0.08), (has("urgency"), 0.06))
    elif has("job_offer") and has("fee"):   # real employers send offer letters too, but never ask for money
        add("job_scam", 0.66)
    if has("loan"):
        add("loan_scam", 0.25, (has("fee"), 0.45), (reach, 0.18), (has("urgency"), 0.10))
    elif has("fee") and has("advance_sale"):
        add("loan_scam", 0.62)
    if has("mistaken_transfer") and has("send_back", "refund_action", "pay_request", "asks_secret"):
        add("qr_payment_scam" if has("refund_action") else "social_engineering", 0.66)
    if has("delivery") and has("pay_request", "fee", "click_link", "asks_secret") and (link or has("fee", "authority", "legal_threat")):
        add("phishing_link" if link else "social_engineering", 0.55, (has("fee", "pay_request"), 0.12), (has("urgency"), 0.08))
    if has("family"):
        add("impersonation", 0.30, (has("pay_request"), 0.42), (has("urgency", "secrecy"), 0.12))
    if has("utility"):
        add("utility_scam", 0.34, (reach, 0.32), (has("urgency"), 0.12), (has("fee", "pay_request"), 0.08))
    if has("account_threat") and has("click_link"):
        add("phishing_link", 0.55, (has("urgency"), 0.15), (has("asks_secret", "kyc"), 0.10))
    if has("secrecy") and has("pay_request", "asks_secret", "urgency"):
        add("social_engineering", 0.66, (has("urgency"), 0.1))
    elif has("urgency") and has("pay_request"):
        add("social_engineering", 0.45, (has("account_threat", "authority"), 0.15))
    return out


def _conversation(text: str, regional: bool = False) -> tuple[list[dict[str, Any]], bool]:
    """Stages reached in a multi-turn chat or transcript, in order. Needs at least 3 labelled turns."""
    turns = [m for line in text.splitlines() if (m := _TURN.match(line))]
    if len(turns) < 3 or len({m.group(1).lower() for m in turns}) < 2:
        return [], False
    timeline, reached = [], []
    for number, turn in enumerate(turns, 1):
        signs = set().union(*(_find(c) for c in _clauses(turn.group(2))))
        if regional:
            signs |= set(find_regional_signs(_URL.sub(" ", turn.group(2)), _REQUESTS))
        for index, (key, label, members) in enumerate(STAGES):
            hit = next((x for x in SIGNS if x in signs & members), None)
            if hit and index not in reached:
                reached.append(index)
                timeline.append({"turn": number, "speaker": turn.group(1).strip(), "stage": key, "stage_label": label,
                                 "sign": SIGNS[hit][0], "quote": turn.group(2).strip()[:220]})
    return timeline, len(reached) >= 3 and reached[-1] == max(reached)


def detect_scam(text: str, regional: bool = False) -> dict[str, Any]:
    """Score, scam types and quoted evidence. `regional` adds the direct Hindi/Marathi signs."""
    phones = check_phone_numbers(text)
    evidence: dict[str, str] = {}
    for clause in _clauses(text):
        for key in _find(clause):
            evidence.setdefault(key, clause[:220])
    if regional:
        for key, quote in find_regional_signs(_URL.sub(" ", text), _REQUESTS).items():
            evidence.setdefault(key, quote)
    link = bool(_LINK.search(text))
    if link and _only_official_links(text):
        link = False
        evidence.pop("click_link", None)
    signs = set(evidence)
    unverified = any(p["status"] == "not_verified" for p in phones)
    scores = _types(signs, unverified, link)

    timeline, escalates = _conversation(text, regional)
    if escalates:
        scores["social_engineering"] = max(scores.get("social_engineering", 0.0), 0.82)

    ranked = sorted(((k, round(v, 2)) for k, v in scores.items() if v >= 0.35), key=lambda kv: -kv[1])
    if ranked:
        score = min(0.97, ranked[0][1] + 0.03 * (len(ranked) - 1))
    else:
        score = min(0.24, 0.03 + max(scores.values(), default=0.0) * 0.8)
    return {
        "score": round(score, 2),
        "types": [{"id": k, "label": SCAM_TYPES[k], "score": v} for k, v in ranked[:4]],
        "signs": [{"id": k, "label": SIGNS[k][0], "quote": evidence[k]} for k in SIGNS if k in evidence and ranked],
        "conversation": timeline,
        "conversation_escalates": escalates,
        "phone_numbers": phones,
    }


def describe(result: Optional[dict[str, Any]]) -> str:
    if not result or not result["types"]:
        return "No known scam pattern was found in the wording."
    return "Looks like: " + ", ".join(t["label"].lower() for t in result["types"]) + "."
