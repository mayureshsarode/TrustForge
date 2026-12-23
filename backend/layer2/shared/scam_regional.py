"""
Direct Hindi, Marathi and Romanized warning signs, used only when RLIM could not translate a message.

This is a safety net, not a translation: it can show that a message is dangerous, but finding
nothing says nothing, so the message then stays "not verified".
"""

from __future__ import annotations

import re
import unicodedata

# Whole words only ("shopping" contains "pin"), and not a postal PIN code
_SECRET = r"(?:\b(?:otps?|pin(?![ -]?code)|password|cvv)\b|ओटीपी|पिन(?! ?कोड)|पासवर्ड|सी ?व्?ही ?व्?ही|सीवीवी|(?:कार्ड|card) (?:नंबर|क्रमांक|number))"
# Hindi and Marathi in English letters. Requests only: "karnar nahi" (I will not) must not match.
_DO = r"(?:kar(?:o|a|en|ein|iye|iyega|aa|aave|ave|do| do| dya| dijiye))"
_GIVE = (rf"(?:(?:share|send|enter|forward|submit|type|confirm) {_DO}|batao|bata ?(?:do|dijiye|dena)|bataye?|bataiye|batayein|"
         r"bhejo|bhejiye|bhej ?(?:do|dijiye|dena)|bheja|de ?(?:do|dijiye)|dijiye|sanga|saanga|sangaa|dya|dyaa|pathva|pathava|daalo|dalo|daliye)")
_PATTERNS = {
    "asks_secret": rf"{_SECRET}.{{0,30}}(?:बता|दें|दीजि|भेज|शेयर|डाल|सांग|द्या|पाठव|टाक|भर|दर्ज|नमूद|\b{_GIVE}\b)|\b{_GIVE}\b.{{0,20}}{_SECRET}",
    "kyc": r"kyc|केवाईसी|केवायसी",
    "account_threat": r"(?:खाता|खाते|अकाउंट|अकाऊंट|कार्ड|सिम|सेवा).{0,30}(?:बंद|ब्लॉक|निलंबित|फ्रीज|समाप्त)|\b(?:khata|khate|account|card|sim)\b.{0,25}\b(?:band|block)\b.{0,10}\b(?:ho|hoga|hoil|kar|jayega)",
    "urgency": r"तुरंत|अभी|आज रात|आज ही|जल्दी|घंटे|लगेच|ताबडतोब|आजच|त्वरित|तात्काळ|तासात|\b(?:turant|abhi|jaldi|lagech|aaj hi|aaj raat)\b",
    "guaranteed_returns": r"(?:गारंटी|पक्का|पक्की|निश्चित|हमी|खात्रीशीर).{0,30}(?:रिटर्न|मुनाफ|कमाई|लाभ|परतावा|नफा)|(?:रिटर्न|मुनाफ|परतावा|नफा).{0,20}(?:गारंटी|हमी)|पैस.{0,12}(?:दोगुन|डबल|दुप्पट)|\b(?:paise|paisa)\b.{0,12}\b(?:double|dugna|duppat)\b",
    "group_invite": r"(?:टेलीग्राम|टेलिग्राम|व्हाट्सए|व्हाट्सऐ|व्हॉट्स|वॉट्स).{0,25}(?:जुड|जॉइन|सामील|ग्रुप|गट)",
    "refund_action": r"(?:स्कैन|स्कॅन|scan).{0,40}(?:रिफंड|परतावा|कैशबैक|कॅशबॅक|refund|cashback)|(?:रिफंड|परतावा|कैशबैक|कॅशबॅक|पैसे पाने|पैसे मिळव|refund|cashback).{0,40}(?:स्कैन|स्कॅन|scan|पिन|\bpin\b)",
    "mistaken_transfer": r"(?:गलती से|चुकून|चुकीने|\b(?:galti se|chukun)\b).{0,60}(?:खात|पैसे|रुपये|रुपए|\b(?:paise|rupaye|account|khat\w*)\b)",
    "send_back": r"(?:वापस|परत|वापिस).{0,20}(?:भेज|कर|पाठव|द्या|दें|दे दो)|\b(?:wapas|vapas|parat)\b.{0,20}\b(?:bhej\w*|kar\w*|pathav\w*|dya)\b",
    "delivery": r"(?:पार्सल|पैकेज|पॅकेज|कूरियर|कुरिअर|parcel|package|courier).{0,60}(?:रुक|रोक|फंस|फँस|बाकी|hold|अटक|अडक|थांब|गलत|चुक|अवैध|बेकायद|ड्रग्स)|(?:चालान|चलान).{0,30}(?:बाकी|बकाया|थकीत|पेंडिंग)|\bchall?an\b.{0,30}\b(?:baki|bakaya|pending)\b|\bparcel\b.{0,40}\b(?:ruka|atka|adakl\w*)",
    "family": r"(?:नया|नवीन|नवा) (?:नंबर|नम्बर)|\b(?:naya|navin|nava|new) (?:number|no)\b|(?:मेरा|मेरी|माझा|माझी).{0,15}(?:एक्सीडेंट|दुर्घटना|अपघात|फोन (?:खो|हरव|गुम))|\b(?:mera|maza|majha)\b.{0,12}\b(?:accident|apghat|phone (?:kho|harav|harvl|gum))",
    "loan": r"(?:लोन|कर्ज|ऋण).{0,30}(?:मंजूर|मंज़ूर|तुरंत|मिल गया|पास)|\bloan\b.{0,30}\b(?:manjur|manzoor|mil gaya|approved|pass)\b",
    "remote_tool": r"एनीडेस्क|ॲनीडेस्क|टीमव्यूअर|any ?desk|quick ?support|team ?viewer|स्क्रीन (?:शेयर|शेअर)|\.apk\b",
    "secrecy": r"(?:किसी को|कोणालाही|कुणालाही).{0,12}(?:मत बता|न बता|सांगू नका)(?!.{0,15}(?:ओटीपी|पिन))|\b(?:kisi ko|konalahi|kunalahi)\b.{0,12}\b(?:mat bat\w*|na bat\w*|sangu nak\w*)|(?:कॉल|\bcall\b).{0,8}(?:बंद|काट|कट|\b(?:band|cut|kat)\b).{0,8}(?:मत|नका|\b(?:mat|naka|nako)\b)",
    "click_link": r"(?:लिंक|\blink\b).{0,25}(?:क्लिक|दबा|खोल|उघड|\b(?:click|open|par|var)\b)",
    "prize": r"लॉटरी|इनाम|बक्षीस|जैकपॉट|विजेता|\b(?:lottery|inaam|inam)\b",
    "fee": r"(?:फीस|फी|शुल्क|चार्ज|डिपॉजिट|दंड|जुर्मान).{0,40}(?:जमा|भेज|दें|भर|पाठव|द्या)|\b(?:charges?|fees?|deposit)\b.{0,30}\b(?:jama|bhej\w*|bhar\w*|pathav\w*)",
    "remote_app": r"एनीडेस्क|ॲनीडेस्क|any ?desk|quick ?support|team ?viewer|(?:ऐप|ॲप|एप).{0,20}(?:इंस्टॉल|डाउनलोड|इन्स्टॉल)",
    "authority": r"पुलिस|पोलीस|सीबीआई|सीबीआय|\bcbi\b|कस्टम|कोर्ट|न्यायालय|\bpolice\b",
    "legal_threat": r"गिरफ्तार|अटक(?:े|\s|ेची)|वारंट|मुकदम|गुन्हा दाखल|डिजिटल अरेस्ट|\bgiraftar",
    "utility": r"(?:बिजली|वीज|गैस|गॅस).{0,40}(?:काट|बंद|तोड|खंडित|कट)|\bbijli\b.{0,30}\b(?:kat|band)",
    "pay_request": r"(?:रुपये|रुपए|₹|पैसे|शुल्क).{0,25}(?:भुगतान|पेमेंट|payment|pay कर|पे कर|भेज|जमा कर|ट्रांसफर|पाठव|भरा|देकर|देऊन)|(?:\b(?:paise|paisa|rupaye|rupay|rs)\b|\b\d{4,}\b).{0,20}\b(?:bhejo|bhejiye|bhej do|bhej dijiye|pathva?|pathava)\b",
    "job": r"(?:घर बैठे|घरबसल्या|पार्ट.?टाइम).{0,40}(?:कमा|कमव|काम|नौकरी|नोकरी)|(?:रोज|दररोज|दिवसाला|प्रतिदिन|हर दिन).{0,25}(?:रुपये|रुपए|₹).{0,15}(?:कमा|कमव|मिळव|पाएं)|(?:नोकरी|नौकरी).{0,15}(?:पक्की|गारंटी|हमी)|\bghar baithe\b.{0,30}\bkama",
    "call_us": r"\d{10}.{0,15}(?:कॉल|फोन|संपर्क|\bcall\b)|(?:कॉल|फोन|संपर्क).{0,20}\d{10}",
}
_COMPILED = {key: re.compile(pattern, re.I) for key, pattern in _PATTERNS.items()}
_NEGATED = re.compile(r"(?:^|\s)(?:न|ना|नहीं|मत|नका|नये|नाही|कभी|कधीही|कधीच|mat|nahi|nahin|naahi|nako|naka|nakaa|nakka|nakos|kabhi|kadhihi|na(?= (?:kar|bat|bhej|de|dal|daal)))(?=[\s,।.!?]|$)", re.I)
_ADVICE = re.compile(r"(?:फर्जी|नकली|खोट[ाीे]|बनावट) (?:है|हैं|होता|होती|होते|आहे|असत)")  # "digital arrest is fake"
_CLAUSE = re.compile(r"[।.!?\n]+")


def _plain(text: str) -> str:
    """Without the nukta dot, which people often leave out (फ़ीस / फीस)."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", text).replace("\u093c", ""))


def find_regional_signs(text: str, requests: set[str]) -> dict[str, str]:
    """{sign: quoted clause}. `requests` are the signs that a negation turns into a warning."""
    found: dict[str, str] = {}
    for clause in filter(None, (c.strip() for c in _CLAUSE.split(text))):
        plain = _plain(clause)
        if _ADVICE.search(plain):
            continue
        negated = bool(_NEGATED.search(plain))
        for key, pattern in _COMPILED.items():
            if pattern.search(plain) and not (negated and key in requests):
                found.setdefault(key, clause[:220])
    return found
