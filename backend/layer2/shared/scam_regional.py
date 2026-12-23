"""
Direct Hindi, Marathi and Romanized warning signs, used only when RLIM could not translate a message.

This is a safety net, not a translation: it can show that a message is dangerous, but finding
nothing says nothing, so the message then stays "not verified".
"""

from __future__ import annotations

import re
import unicodedata

_SECRET = r"(?:otp|ओटीपी|pin|पिन|पासवर्ड|password|cvv)"
_PATTERNS = {
    "asks_secret": rf"{_SECRET}.{{0,30}}(?:बता|दें|दीजि|भेज|शेयर|डाल|सांग|द्या|पाठव|टाक|\b(?:batao|bataye?|bataiye|bhejo|bhejiye|de do|share karo|sanga|dya|pathva)\b)",
    "kyc": r"kyc|केवाईसी|केवायसी",
    "account_threat": r"(?:खाता|खाते|अकाउंट|अकाऊंट|कार्ड|सिम|सेवा).{0,30}(?:बंद|ब्लॉक|निलंबित|फ्रीज)|\b(?:khata|khate|account|card|sim)\b.{0,25}\b(?:band|block)\b.{0,10}\b(?:ho|hoga|hoil|kar|jayega)",
    "urgency": r"तुरंत|अभी|आज रात|आज ही|जल्दी|घंटे|लगेच|ताबडतोब|आजच|त्वरित|तात्काळ|तासात|\b(?:turant|abhi|jaldi|lagech|aaj hi|aaj raat)\b",
    "guaranteed_returns": r"(?:गारंटी|पक्का|निश्चित|हमी|खात्रीशीर).{0,30}(?:रिटर्न|मुनाफ|कमाई|लाभ|परतावा|नफा)|(?:रिटर्न|मुनाफ|परतावा|नफा).{0,20}(?:गारंटी|हमी)|पैस.{0,12}(?:दोगुन|डबल|दुप्पट)|\b(?:paise|paisa)\b.{0,12}\b(?:double|dugna|duppat)\b",
    "group_invite": r"(?:टेलीग्राम|टेलिग्राम|व्हाट्सए|व्हाट्सऐ|व्हॉट्स|वॉट्स).{0,25}(?:जुड|जॉइन|सामील|ग्रुप|गट)",
    "refund_action": r"(?:स्कैन|स्कॅन|scan).{0,40}(?:रिफंड|परतावा|कैशबैक|कॅशबॅक|refund|cashback)|(?:रिफंड|परतावा|कैशबैक|कॅशबॅक|पैसे पाने|पैसे मिळव|refund|cashback).{0,40}(?:स्कैन|स्कॅन|scan|पिन|\bpin\b)",
    "prize": r"लॉटरी|इनाम|बक्षीस|जैकपॉट|विजेता|\b(?:lottery|inaam|inam)\b",
    "fee": r"(?:फीस|शुल्क|चार्ज).{0,25}(?:जमा|भेज|दें|भर|पाठव|द्या)",
    "remote_app": r"एनीडेस्क|ॲनीडेस्क|any ?desk|quick ?support|team ?viewer|(?:ऐप|ॲप|एप).{0,20}(?:इंस्टॉल|डाउनलोड|इन्स्टॉल)",
    "authority": r"पुलिस|पोलीस|सीबीआई|सीबीआय|\bcbi\b|कस्टम|कोर्ट|न्यायालय|\bpolice\b",
    "legal_threat": r"गिरफ्तार|अटक(?:े|\s|ेची)|वारंट|मुकदम|गुन्हा दाखल|डिजिटल अरेस्ट|\bgiraftar",
    "utility": r"(?:बिजली|वीज|गैस|गॅस).{0,40}(?:काट|बंद|तोड|खंडित|कट)|\bbijli\b.{0,30}\b(?:kat|band)",
    "pay_request": r"(?:रुपये|रुपए|₹|पैसे).{0,25}(?:भेज|जमा|ट्रांसफर|पाठव|भरा)|\b(?:paise|paisa|rupaye)\b.{0,20}\b(?:bhejo|bhejiye|bhej do|pathva)\b",
    "job": r"(?:घर बैठे|घरबसल्या|पार्ट.?टाइम).{0,40}(?:कमा|काम|नौकरी|नोकरी)|\bghar baithe\b.{0,30}\bkama",
    "call_us": r"\d{10}.{0,15}(?:कॉल|फोन|संपर्क|\bcall\b)|(?:कॉल|फोन|संपर्क).{0,20}\d{10}",
}
_COMPILED = {key: re.compile(pattern, re.I) for key, pattern in _PATTERNS.items()}
_NEGATED = re.compile(r"(?:^|\s)(?:न|ना|नहीं|मत|नका|नये|नाही|कभी|कधीही|कधीच|mat|nahi|nako|naka)(?=[\s,।.!?]|$)", re.I)
_CLAUSE = re.compile(r"[।.!?\n]+")


def _plain(text: str) -> str:
    """Without the nukta dot, which people often leave out (फ़ीस / फीस)."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).replace("\u093c", ""))


def find_regional_signs(text: str, requests: set[str]) -> dict[str, str]:
    """{sign: quoted clause}. `requests` are the signs that a negation turns into a warning."""
    found: dict[str, str] = {}
    for clause in filter(None, (c.strip() for c in _CLAUSE.split(text))):
        plain = _plain(clause)
        negated = bool(_NEGATED.search(plain))
        for key, pattern in _COMPILED.items():
            if pattern.search(plain) and not (negated and key in requests):
                found.setdefault(key, clause[:220])
    return found
