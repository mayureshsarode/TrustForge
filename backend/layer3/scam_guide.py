"""
What each scam type is and what to do about it, in English, Hindi and Marathi. Fixed text, so the
advice is the same with or without an LLM and never contains instructions taken from a message.
"""

from __future__ import annotations

from typing import Any, Optional

LANGUAGES = ("en", "hi", "mr")

# id: (name, what it is) per language
TYPES: dict[str, dict[str, tuple[str, str]]] = {
    "fake_kyc": {
        "en": ("Fake KYC request", "Someone pretends your KYC has expired so you will share documents, codes or money."),
        "hi": ("फर्जी KYC अनुरोध", "कोई आपका KYC खत्म होने का झूठ बोलकर दस्तावेज़, कोड या पैसे लेना चाहता है।"),
        "mr": ("बनावट KYC विनंती", "तुमचे KYC संपले असे खोटे सांगून कोणी कागदपत्रे, कोड किंवा पैसे मागत आहे."),
    },
    "investment_scam": {
        "en": ("Investment scam", "It promises high or guaranteed profit. No genuine investment can guarantee returns like this."),
        "hi": ("निवेश धोखाधड़ी", "इसमें पक्के या बहुत ज़्यादा मुनाफ़े का वादा है। कोई असली निवेश ऐसी गारंटी नहीं दे सकता।"),
        "mr": ("गुंतवणूक फसवणूक", "यात खात्रीशीर किंवा खूप जास्त नफ्याचे आश्वासन आहे. खरी गुंतवणूक अशी हमी देऊ शकत नाही."),
    },
    "phishing_link": {
        "en": ("Phishing link", "The link leads to a fake or suspicious website made to steal your details."),
        "hi": ("फ़िशिंग लिंक", "यह लिंक आपकी जानकारी चुराने वाली नकली या संदिग्ध वेबसाइट पर ले जाता है।"),
        "mr": ("फिशिंग लिंक", "ही लिंक तुमची माहिती चोरणाऱ्या बनावट किंवा संशयास्पद वेबसाइटवर नेते."),
    },
    "fake_customer_care": {
        "en": ("Fake customer care", "The sender acts as bank or company support, but the contact is not verified."),
        "hi": ("नकली कस्टमर केयर", "भेजने वाला बैंक या कंपनी का सपोर्ट बन रहा है, लेकिन यह संपर्क सत्यापित नहीं है।"),
        "mr": ("बनावट कस्टमर केअर", "पाठवणारा बँक किंवा कंपनीचा सपोर्ट असल्याचे भासवत आहे, पण हा संपर्क पडताळलेला नाही."),
    },
    "qr_payment_scam": {
        "en": ("QR / UPI payment scam", "You are told you will receive money, but scanning or entering your PIN sends money out."),
        "hi": ("QR / UPI भुगतान धोखाधड़ी", "कहा जाता है कि पैसे मिलेंगे, लेकिन स्कैन करने या PIN डालने से आपके पैसे चले जाते हैं।"),
        "mr": ("QR / UPI पेमेंट फसवणूक", "पैसे मिळतील असे सांगितले जाते, पण स्कॅन केल्यावर किंवा PIN टाकल्यावर तुमचे पैसे जातात."),
    },
    "credential_theft": {
        "en": ("OTP, PIN or password theft", "It asks for a secret code. No bank or company needs your OTP, PIN or password."),
        "hi": ("OTP, PIN या पासवर्ड की चोरी", "इसमें गुप्त कोड माँगा गया है। किसी बैंक या कंपनी को आपके OTP, PIN या पासवर्ड की ज़रूरत नहीं होती।"),
        "mr": ("OTP, PIN किंवा पासवर्ड चोरी", "यात गुप्त कोड मागितला आहे. कोणत्याही बँकेला तुमचा OTP, PIN किंवा पासवर्ड लागत नाही."),
    },
    "remote_access": {
        "en": ("Remote access app scam", "It asks you to install an app that lets a stranger see or control your phone."),
        "hi": ("रिमोट ऐप धोखाधड़ी", "यह ऐसा ऐप डालने को कहता है जिससे कोई अजनबी आपका फ़ोन देख या चला सकता है।"),
        "mr": ("रिमोट ॲप फसवणूक", "अनोळखी व्यक्तीला तुमचा फोन पाहता किंवा वापरता येईल असे ॲप टाकायला सांगितले आहे."),
    },
    "authority_threat": {
        "en": ("Fake police or government threat", "Someone claims to be an official and threatens arrest. There is no such thing as a 'digital arrest'."),
        "hi": ("नकली पुलिस या सरकारी धमकी", "कोई अधिकारी बनकर गिरफ़्तारी की धमकी दे रहा है। 'डिजिटल अरेस्ट' जैसी कोई चीज़ नहीं होती।"),
        "mr": ("बनावट पोलीस किंवा सरकारी धमकी", "कोणी अधिकारी असल्याचे भासवून अटकेची धमकी देत आहे. 'डिजिटल अरेस्ट' असे काहीही नसते."),
    },
    "prize_scam": {
        "en": ("Prize or lottery scam", "It says you won something you never entered for, then asks for money or details."),
        "hi": ("इनाम या लॉटरी धोखाधड़ी", "जिस इनाम के लिए आपने भाग नहीं लिया, उसे जीतने की बात कहकर पैसे या जानकारी माँगी जाती है।"),
        "mr": ("बक्षीस किंवा लॉटरी फसवणूक", "भाग न घेतलेले बक्षीस जिंकल्याचे सांगून पैसे किंवा माहिती मागितली जाते."),
    },
    "job_scam": {
        "en": ("Job or task scam", "It offers easy work for high pay. Later you are asked to pay to continue or withdraw."),
        "hi": ("नौकरी या टास्क धोखाधड़ी", "आसान काम के बदले ज़्यादा कमाई का लालच है। बाद में पैसे जमा करने को कहा जाता है।"),
        "mr": ("नोकरी किंवा टास्क फसवणूक", "सोप्या कामासाठी जास्त कमाईचे आमिष आहे. नंतर पैसे भरायला सांगितले जाते."),
    },
    "loan_scam": {
        "en": ("Loan or advance fee scam", "It asks for a fee before giving a loan. Genuine lenders do not work this way."),
        "hi": ("लोन या एडवांस फ़ीस धोखाधड़ी", "लोन देने से पहले फ़ीस माँगी जा रही है। असली बैंक ऐसा नहीं करते।"),
        "mr": ("कर्ज किंवा आगाऊ शुल्क फसवणूक", "कर्ज देण्याआधी शुल्क मागितले जात आहे. खरे कर्जदाते असे करत नाहीत."),
    },
    "impersonation": {
        "en": ("Family or friend impersonation", "Someone pretends to be a person you know, on a new number, and asks for money."),
        "hi": ("परिवार या दोस्त बनकर धोखाधड़ी", "कोई नए नंबर से आपका परिचित बनकर पैसे माँग रहा है।"),
        "mr": ("नातेवाईक किंवा मित्र असल्याचे भासवणे", "कोणी नवीन नंबरवरून तुमच्या ओळखीचा असल्याचे सांगून पैसे मागत आहे."),
    },
    "utility_scam": {
        "en": ("Fake bill or disconnection notice", "It threatens to cut your connection so you will call a number or pay quickly."),
        "hi": ("फर्जी बिल या कनेक्शन काटने की सूचना", "कनेक्शन काटने की धमकी देकर जल्दी कॉल या भुगतान कराने की कोशिश है।"),
        "mr": ("बनावट बिल किंवा जोडणी तोडण्याची सूचना", "जोडणी तोडण्याची धमकी देऊन घाईत कॉल किंवा पेमेंट करायला लावले जात आहे."),
    },
    "social_engineering": {
        "en": ("Social engineering", "The sender uses pressure or trust, step by step, to make you act without checking."),
        "hi": ("मनोवैज्ञानिक धोखाधड़ी", "भेजने वाला दबाव या भरोसे का इस्तेमाल करके आपसे बिना जाँचे काम करवाना चाहता है।"),
        "mr": ("मानसिक दबावाची फसवणूक", "दबाव किंवा विश्वास वापरून तुम्हाला न तपासता कृती करायला लावले जात आहे."),
    },
}

ACTIONS: dict[str, dict[str, str]] = {
    "no_secret": {"en": "Do not share your OTP, PIN, CVV or password with anyone.",
                  "hi": "अपना OTP, PIN, CVV या पासवर्ड किसी को न बताएँ।", "mr": "तुमचा OTP, PIN, CVV किंवा पासवर्ड कोणालाही सांगू नका."},
    "no_link": {"en": "Do not open the link. Type the official website address yourself or use the official app.",
                "hi": "लिंक न खोलें। आधिकारिक वेबसाइट का पता खुद टाइप करें या आधिकारिक ऐप इस्तेमाल करें।",
                "mr": "लिंक उघडू नका. अधिकृत वेबसाइटचा पत्ता स्वतः टाइप करा किंवा अधिकृत ॲप वापरा."},
    "no_pay": {"en": "Do not send any money.", "hi": "कोई पैसा न भेजें।", "mr": "कोणतेही पैसे पाठवू नका."},
    "no_pin": {"en": "Do not scan the QR or enter your UPI PIN. You never need a PIN to receive money.",
               "hi": "QR स्कैन न करें और UPI PIN न डालें। पैसे पाने के लिए PIN की ज़रूरत कभी नहीं होती।",
               "mr": "QR स्कॅन करू नका आणि UPI PIN टाकू नका. पैसे मिळवण्यासाठी PIN कधीच लागत नाही."},
    "no_app": {"en": "Do not install the app. If you already did, disconnect the internet, remove it and call your bank.",
               "hi": "ऐप इंस्टॉल न करें। कर लिया है तो इंटरनेट बंद करें, ऐप हटाएँ और बैंक को कॉल करें।",
               "mr": "ॲप इन्स्टॉल करू नका. केले असल्यास इंटरनेट बंद करा, ॲप काढा आणि बँकेला कॉल करा."},
    "hang_up": {"en": "End the call. Real officers do not arrest or take payments over a video call.",
                "hi": "कॉल काट दें। असली अधिकारी वीडियो कॉल पर न गिरफ़्तार करते हैं, न पैसे लेते हैं।",
                "mr": "कॉल बंद करा. खरे अधिकारी व्हिडिओ कॉलवर अटक करत नाहीत किंवा पैसे घेत नाहीत."},
    "official_number": {"en": "Call the bank or company using the number on its official website or your card, not the one in this message.",
                        "hi": "बैंक या कंपनी को उसकी आधिकारिक वेबसाइट या अपने कार्ड पर लिखे नंबर से कॉल करें, इस संदेश वाले नंबर से नहीं।",
                        "mr": "बँक किंवा कंपनीला त्यांच्या अधिकृत वेबसाइटवरील किंवा कार्डवरील नंबरवर कॉल करा, या संदेशातील नंबरवर नाही."},
    "call_person": {"en": "Call the person on their old number and confirm before doing anything.",
                    "hi": "कुछ भी करने से पहले उस व्यक्ति को उनके पुराने नंबर पर कॉल करके पुष्टि करें।",
                    "mr": "काहीही करण्याआधी त्या व्यक्तीला जुन्या नंबरवर कॉल करून खात्री करा."},
    "check_sebi": {"en": "Check that the adviser or company is registered on SEBI's official website.",
                   "hi": "SEBI की आधिकारिक वेबसाइट पर जाँचें कि सलाहकार या कंपनी पंजीकृत है या नहीं।",
                   "mr": "सल्लागार किंवा कंपनी नोंदणीकृत आहे का ते SEBI च्या अधिकृत वेबसाइटवर तपासा."},
    "report": {"en": "If you already paid or shared details, call 1930 at once, report at cybercrime.gov.in and tell your bank.",
               "hi": "अगर पैसे भेज दिए हैं या जानकारी दे दी है, तो तुरंत 1930 पर कॉल करें, cybercrime.gov.in पर शिकायत करें और बैंक को बताएँ।",
               "mr": "पैसे पाठवले असतील किंवा माहिती दिली असेल तर लगेच 1930 वर कॉल करा, cybercrime.gov.in वर तक्रार करा आणि बँकेला कळवा."},
    "stay_careful": {"en": "Still check the sender yourself before you pay or share anything.",
                     "hi": "फिर भी पैसे भेजने या जानकारी देने से पहले भेजने वाले की खुद जाँच करें।",
                     "mr": "तरीही पैसे देण्याआधी किंवा माहिती देण्याआधी पाठवणाऱ्याची स्वतः खात्री करा."},
}

_PLAN = {
    "fake_kyc": ["no_link", "no_secret", "official_number"], "investment_scam": ["no_pay", "check_sebi"],
    "phishing_link": ["no_link", "no_secret"], "fake_customer_care": ["official_number", "no_secret"],
    "qr_payment_scam": ["no_pin", "no_pay"], "credential_theft": ["no_secret", "official_number"],
    "remote_access": ["no_app", "no_secret"], "authority_threat": ["hang_up", "no_pay"],
    "prize_scam": ["no_pay", "no_secret"], "job_scam": ["no_pay", "no_link"], "loan_scam": ["no_pay", "official_number"],
    "impersonation": ["call_person", "no_pay"], "utility_scam": ["official_number", "no_pay"],
    "social_engineering": ["no_pay", "no_secret", "official_number"],
}

_VERDICTS = {
    "Safe": {"en": "No known scam signs were found.", "hi": "धोखाधड़ी का कोई जाना-पहचाना संकेत नहीं मिला।", "mr": "फसवणुकीचे कोणतेही ज्ञात संकेत आढळले नाहीत."},
    "Inconclusive": {"en": "We could not fully check this. Treat it as unverified, not as safe.",
                     "hi": "हम इसकी पूरी जाँच नहीं कर सके। इसे सुरक्षित नहीं, असत्यापित मानें।",
                     "mr": "आम्ही याची पूर्ण तपासणी करू शकलो नाही. हे सुरक्षित नाही, तर न पडताळलेले समजा."},
    "Malicious": {"en": "This looks dangerous. Do not act on it.", "hi": "यह खतरनाक लगता है। इस पर कोई कार्रवाई न करें।", "mr": "हे धोकादायक वाटते. यावर कोणतीही कृती करू नका."},
}
_VERDICTS["Suspicious"] = _VERDICTS["Malicious"]
# Words were read and look harmless, but the video or speaker could not be confirmed (still "Inconclusive")
_VERDICTS["UnconfirmedVideo"] = {
    "en": "No scam words found. We could not check whether this video is real. Confirm with the person before you act.",
    "hi": "धोखाधड़ी वाले कोई शब्द नहीं मिले। हम यह नहीं जाँच सके कि यह वीडियो असली है या नहीं। कुछ भी करने से पहले उस व्यक्ति से पुष्टि करें।",
    "mr": "फसवणुकीचे कोणतेही शब्द आढळले नाहीत. हा व्हिडिओ खरा आहे की नाही हे आम्ही तपासू शकलो नाही. काहीही करण्याआधी त्या व्यक्तीकडून खात्री करा.",
}
_VERDICTS["UnconfirmedAudio"] = {
    "en": "No scam words found. We could not confirm who is speaking. Confirm with the person before you act.",
    "hi": "धोखाधड़ी वाले कोई शब्द नहीं मिले। हम यह पुष्टि नहीं कर सके कि कौन बोल रहा है। कुछ भी करने से पहले उस व्यक्ति से पुष्टि करें।",
    "mr": "फसवणुकीचे कोणतेही शब्द आढळले नाहीत. कोण बोलत आहे याची आम्ही खात्री करू शकलो नाही. काहीही करण्याआधी त्या व्यक्तीकडून खात्री करा.",
}


def scam_summary(text_data: Optional[dict], link_qr: Optional[dict]) -> dict[str, Any]:
    """Scam types from the wording (Module 1) plus confirmed link and QR findings (Module 3)."""
    analysis = dict((text_data or {}).get("scam_analysis") or {})
    scores = {t["id"]: float(t["score"]) for t in analysis.get("types") or [] if t.get("id") in TYPES}
    link_qr = link_qr or {}
    url_risk = link_qr.get("url_risk_score") or 0.0
    payloads = (link_qr.get("qr_analysis") or {}).get("payloads") or []
    qr_risk = max(
        (max(p.get("qr_risk_score") or 0.0, p.get("claim_mismatch_score") or 0.0) for p in payloads if p.get("payment_intent")),
        default=0.0,
    )
    if url_risk >= 0.65:
        scores["phishing_link"] = max(scores.get("phishing_link", 0.0), url_risk)
    if qr_risk >= 0.65:
        scores["qr_payment_scam"] = max(scores.get("qr_payment_scam", 0.0), qr_risk)
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])[:4]
    analysis["types"] = [{"id": k, "label": TYPES[k]["en"][0], "score": round(v, 2)} for k, v in ranked]
    return analysis


def guidance(classification: str, types: list[dict], has_link: bool = True) -> dict[str, dict[str, Any]]:
    """{language: {headline, types: [{name, what}], actions}}. Link advice is left out when there is no link."""
    ids = [t["id"] for t in types]
    if classification == "Safe" and not ids:
        plan = ["stay_careful"]
    else:
        plan = [a for t in ids[:3] for a in _PLAN[t] if has_link or a != "no_link"] or ["no_pay", "no_secret", "official_number"]
        plan = list(dict.fromkeys(plan))[:5] + ["report"]
    verdict = _VERDICTS.get(classification, _VERDICTS["Inconclusive"])
    return {
        lang: {
            "headline": verdict[lang],
            "types": [{"id": i, "name": TYPES[i][lang][0], "what": TYPES[i][lang][1]} for i in ids],
            "actions": [ACTIONS[a][lang] for a in plan],
        }
        for lang in LANGUAGES
    }
