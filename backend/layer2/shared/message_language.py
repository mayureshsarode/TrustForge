"""
message_language.py
===================
PRISM | Layer 2 | Shared access to RLIM (regional-language preprocessing)

Modules 1 and 3 run in one Layer 2 process and call `get_interpreter()`, so they share one
RLIMService (one copy of the models) and one result per message. The result never travels
through a request: callers cannot supply a translation.

Only `success` and `bypassed` RLIM results provide text to interpret. Everything else means
"language not resolved", which is different from "nothing suspicious".
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
import unicodedata
from collections import OrderedDict
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from threading import Lock
from typing import Optional

from layer2.rlim import RLIMService
from layer2.rlim.entities import extract_entities
from layer2.rlim.interfaces import LanguageIdentifier
from layer2.rlim.language import IndicLIDIdentifier, detect_scripts
from layer2.rlim.schemas import LanguageDetection, LanguageStatus, PreprocessingResult, ProcessingStatus
from layer2.rlim.transliteration import _SHARED, _SPELLINGS, _VERBS, _WORDS

log = logging.getLogger(__name__)

MAX_MODEL_CHARS = 4000     # longer regional text would occupy the single worker for minutes
CACHE_ENTRIES = 32
CACHE_SECONDS = 300        # long enough for one scan; messages are not kept longer
DEFAULT_TIMEOUT = 75.0     # allows a cold model load, and is below Layer 3's own timeouts

# ---------------------------------------------------------------------------
# Plain English needs no model
# ---------------------------------------------------------------------------

# Any of these sends the clause to IndicLID. The first part is RLIM's own vocabulary.
_REGIONAL_WORDS = frozenset().union(_SHARED, *_VERBS.values(), *_WORDS.values(), *(s.keys() for s in _SPELLINGS.values())) | frozenset(
    "nai nay nahee naahin matt mt bina mana band nakko nakka kadhi hota hoti hote honar gaya gayi gaye raha rahi rahe "
    "tha thi hoon hu hua hui wala wali milenge milegi mile milel milnar wapas vapas paise paisa lene lena leke karke "
    "karein karen karo kara kya kyun kaise kab jab tab toh bhai didi sirf bas yahan wahan isse usse inka unka iska "
    "uska hamara tumhara jeeta jeete inam prapt karun karne zaroor jarur tar pan ahet nahit yeil ghya".split()
)
_ENGLISH_WORDS = frozenset(
    # function words
    "a an the this that these those i you he she it we they me him her us them my your his its our their who whom "
    "which what when where why how is are was were be been being am do does did don doesn didn has have had having "
    "will would shall should can could may might must won isn aren wasn cannot not no nor never none and or but if "
    "then else than so because while until unless to of in on at by for from with without into onto over under "
    "about after before between through during within up down out off again once here there now today tomorrow "
    "yesterday soon immediately all any both each few more most other some such only own same too very just also "
    "even as like via per s t re ll ve d m please ok okay yes hi hello hey dear sir madam friend thanks thank "
    "regards congratulations welcome sorry "
    # everyday and financial messages
    "see get got give given take taken make made go going come came let know tell ask asked say said need want wait "
    "use used using open opened close closed click visit check call contact reply send sent sending receive received "
    "receiving pay paid paying payable payment payments transfer transferred claim claimed collect scan scanned "
    "scanning share sharing enter entered entering verify verified verification update updated complete completed "
    "confirm confirmed approve approved approving credit credited debit debited deposit deposited withdraw refund "
    "refunds refunded cashback cash money amount rupees rupee inr rs total bill bills invoice due fee fees charge "
    "charges cost price tax gst discount offer offers save free gift prize prizes reward rewards bonus won win winner "
    "lottery lucky draw order orders ordered purchase product items item delivery delivered delay delayed shop store "
    "merchant payee customer customers account accounts bank banks banking card cards number numbers name code codes "
    "qr upi otp pin kyc pan aadhaar atm cvv ifsc app apps online link links website site page login password "
    "passcode message messages mail email phone mobile sms transaction transactions request requests reference id "
    "ids mandate autopay subscription recurring monthly emi sip one two three first last next time times day days "
    "week month year hour hours minute minutes urgent urgently blocked suspended frozen deactivated activate "
    "activated expire expired expires avoid beware careful warning alert alerts scam scams fraud fraudulent fake "
    "safe secure securely official notice notices never trust worry instead rent food coffee tea lunch dinner ticket "
    "tickets booking book table meeting office home good morning evening night new old balance loan loans interest "
    "investment invest fund funds share shares stock market income report support service services team help "
    # words common in calls and scam messages
    "done doing install installed download downloaded update calling called caller agent officer police court arrest "
    "warrant legal case parcel customs department government kindly process processing register registration join "
    "group channel tips profit profits return returns guaranteed assured daily weekly job jobs work working task tasks "
    "earn salary part interview document documents number line stay disconnect disconnected electricity power bill "
    "screen control unblock reactivate block suspend close member selected limited seats slots hurry instant approved "
    "believe understand problem issue solve fix wait moment minute alright right wrong really sure fine great nothing "
    "something anything everything someone anyone much many long little big small thing things people person friend "
    "son daughter mother father mum mom dad brother sister hospital accident emergency lost broken".split()
)
# Grammar words that are not also Hindi or Marathi words in English letters (so no "the", "to", "is", "me", "do")
_ENGLISH_GRAMMAR = frozenset(
    "of and with your you they their there this that these those which what when where who are was were been have has "
    "had will would should could can cannot from about because before after an for by as it its at on or if not".split()
)
_WORD = re.compile(r"[A-Za-z]+")


def _is_plain_english(prose: str) -> bool:
    """Conservative: any regional word, or too many unknown words, means "not sure"."""
    if not prose.isascii():
        return False
    words = _WORD.findall(prose)
    if not words or any(w.lower() in _REGIONAL_WORDS for w in words):
        return False
    # A full sentence held together by English grammar is English, whatever its topic
    grammar = [w.lower() for w in words if w.lower() in _ENGLISH_GRAMMAR]
    everyday = [w for w in words if w.lower() in _ENGLISH_WORDS]
    if len(words) >= 6 and len(set(grammar)) >= 2 and len(everyday) >= 0.4 * len(words):
        return True
    known = [w for w in words if w.lower() in _ENGLISH_WORDS]
    unknown = [w for w in words if w.lower() not in _ENGLISH_WORDS]
    names = [w for w in unknown if w[0].isupper() and w[1:].islower()]
    if not known:
        return len(names) == len(words) <= 2  # "Regards, Rahul": a name reads the same in any language
    if not prose.isupper():
        names += [w for w in unknown if w.isupper()]  # abbreviations inside ordinary text
    return len(unknown) - len(names) <= 0.25 * len(words) and len(known) >= len(names) / 2


class EnglishFirstIdentifier:
    """
    RLIM language identifier that recognises plain English without loading a model and leaves
    everything else to IndicLID. RLIM's own regional cues still take precedence over this result.
    """

    def __init__(self, fallback: Optional[LanguageIdentifier] = None):
        self._fallback = fallback

    def identify(self, text: str) -> LanguageDetection:
        if _is_plain_english(text):
            return LanguageDetection(languages=["en"], scripts=["Latn"], status=LanguageStatus.IDENTIFIED)
        if self._fallback is None:
            return LanguageDetection(languages=["und"], scripts=detect_scripts(text), status=LanguageStatus.MODEL_UNAVAILABLE)
        identify = getattr(self._fallback, "identify_prose", self._fallback.identify)
        return identify(text)  # RLIM has already masked the identifiers


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Interpretation:
    """English view of one message. `text` is None when the language was not resolved."""

    status: str
    text: Optional[str] = None
    translated: bool = False
    languages: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def resolved(self) -> bool:
        return self.text is not None

    def summary(self) -> dict:
        """For API responses; leaves out the message itself."""
        return {"status": self.status, "languages": self.languages, "warnings": self.warnings}


_RUPEE = re.compile(r"₹|\bINR\b|\bRs\b|रु|रू|\brupees?\b|/-", re.I)
_SCALES = (("crore", 1e7), ("करोड", 1e7), ("कोटी", 1e7), ("lakh", 1e5), ("lac", 1e5), ("लाख", 1e5),
           ("thousand", 1e3), ("हजार", 1e3), ("हज़ार", 1e3))


def parse_rupees(value: str) -> Optional[float]:
    """Numeric value of an amount exactly as written, e.g. '₹५,०००' or '2 लाख रुपये'."""
    if not _RUPEE.search(value) or re.search(r"[+\-−]\s*\d", value):
        return None
    m = re.search(r"\d+(?:[,٬]\d+)*(?:[.٫]\d+)?", value)
    if not m:
        return None
    digits = "".join(str(unicodedata.digit(c)) if c.isdigit() else "." if c in ".٫" else "" for c in m.group())
    # NFD makes the two spellings of ड़/ज़ compare equal
    lowered = unicodedata.normalize("NFD", value.lower())
    factor = next((f for word, f in _SCALES if unicodedata.normalize("NFD", word) in lowered), 1)
    return round(float(digits) * factor, 2)


def _with_plain_amounts(result: PreprocessingResult) -> str:
    """
    The English view with every rupee amount rewritten as 'Rs <number>'. Values come from the
    original message; RLIM guarantees that amounts keep their order.
    """
    text = result.english_analysis_text or ""
    original = [e.value for e in result.entities if e.kind == "amount"]
    placed = [e for e in extract_entities(text) if e.kind == "amount"]
    if len(original) != len(placed):
        return text
    for value, entity in reversed(list(zip(original, placed))):
        amount = parse_rupees(value)
        if amount is not None:
            text = f"{text[:entity.start]}Rs {amount:.2f}{text[entity.end:]}"
    return text


def _interpretation(result: PreprocessingResult) -> Interpretation:
    usable = result.status in (ProcessingStatus.SUCCESS, ProcessingStatus.BYPASSED)
    return Interpretation(
        status=result.status.value,
        text=result.english_analysis_text if usable else None,
        translated=result.status == ProcessingStatus.SUCCESS,
        languages=list(result.detection.languages),
        warnings=list(result.warnings),
    )


@dataclass(frozen=True)
class MessageView:
    """`language` feeds Module 1; `comparison_text` has readable amounts for Module 3."""

    language: Interpretation
    comparison_text: Optional[str] = None


_UNAVAILABLE = MessageView(Interpretation("model_unavailable", warnings=["Regional-language analysis is unavailable."]))


# ---------------------------------------------------------------------------
# Shared interpreter
# ---------------------------------------------------------------------------

def _timeout() -> float:
    try:
        return max(1.0, float(os.environ.get("PRISM_RLIM_TIMEOUT", DEFAULT_TIMEOUT)))
    except ValueError:
        return DEFAULT_TIMEOUT


class MessageInterpreter:
    """Runs RLIM once per message, off the event loop, with a time limit."""

    def __init__(self, service: Optional[RLIMService] = None):
        if service is None:
            configured = os.environ.get("PRISM_RLIM_DIR")
            root = Path(configured) if configured else Path.home() / ".local" / "share" / "prism-rlim"
            lid = IndicLIDIdentifier(native_model=root / "ftn.bin", roman_model=root / "ftr.bin")
            service = RLIMService(root, identifier=EnglishFirstIdentifier(lid))
        self._service = service
        self._english_only = RLIMService(identifier=EnglishFirstIdentifier())  # never reaches a model
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="rlim_worker")
        self._cache: OrderedDict[str, tuple[float, Future]] = OrderedDict()
        self._lock = Lock()

    def _process(self, text: str) -> MessageView:
        return self._view(self._service.process(text))

    @staticmethod
    def _view(result: PreprocessingResult) -> MessageView:
        language = _interpretation(result)
        return MessageView(language, _with_plain_amounts(result) if language.resolved else None)

    def _submit(self, text: str) -> Future:
        """One run per message, shared by simultaneous callers. Failures are not remembered."""
        now = time.monotonic()
        with self._lock:
            for key in [k for k, (at, f) in self._cache.items() if f.done() and now - at > CACHE_SECONDS]:
                del self._cache[key]
            if text in self._cache:
                return self._cache[text][1]
            future = self._executor.submit(self._process, text)
            self._cache[text] = (now, future)
            while len(self._cache) > CACHE_ENTRIES:
                self._cache.popitem(last=False)

        def forget_failure(done: Future) -> None:
            if done.cancelled() or done.exception() or done.result().language.status == "model_unavailable":
                with self._lock:
                    if self._cache.get(text, (0, None))[1] is done:
                        del self._cache[text]

        future.add_done_callback(forget_failure)
        return future

    async def interpret(self, text: str) -> MessageView:
        """Never raises: a failure or timeout is reported as model_unavailable."""
        text = text.strip()
        try:
            english = self._english_only.process(text)
            if english.status == ProcessingStatus.BYPASSED:
                return self._view(english)
            if len(text) > MAX_MODEL_CHARS:
                return MessageView(Interpretation("too_long", warnings=["The message is too long for language analysis."]))
            future = asyncio.wrap_future(self._submit(text))
            # asyncio.wait does not cancel the shared work when this caller stops waiting
            done, _ = await asyncio.wait({future}, timeout=_timeout())
            if not done:
                future.add_done_callback(lambda f: f.cancelled() or f.exception())
                log.warning("Regional-language analysis timed out")
                return _UNAVAILABLE
            return future.result()
        except Exception:
            log.exception("Regional-language analysis failed")
            return _UNAVAILABLE


@lru_cache(maxsize=1)
def get_interpreter() -> MessageInterpreter:
    """The process-wide interpreter. Models load on the first message that needs them."""
    return MessageInterpreter()
