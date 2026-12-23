"""
url_intelligence.py
===================
PRISM | Layer 2 | Shared URL intelligence (single implementation)

Used by Module 1 (text) and Module 3 (link/QR/payment) through their own
`url_analyzer.py` wrappers. Covers URL extraction, registrable-domain parsing,
typosquat / homoglyph / punycode detection, static risk scoring and domain age.
Standard library only (python-whois is optional); never opens the analysed URL.
"""

from __future__ import annotations

import difflib
import ipaddress
import json
import logging
import re
import threading
import time
import unicodedata
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Optional
from urllib.parse import urlparse

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Whitelist of legitimate Indian financial / regulatory domains
# ---------------------------------------------------------------------------
# Keep all entries as lowercase, fully-qualified registrable domains.
# Format: <subdomain_stripped>.tld   e.g. "sebi.gov.in" not "www.sebi.gov.in"
#
# Add new trusted domains here — the rest of the logic picks them up
# automatically without any other changes.
# ---------------------------------------------------------------------------
LEGITIMATE_DOMAINS: list[str] = [
    # Regulators & Government
    "sebi.gov.in",
    "nseindia.com",
    "bseindia.com",
    "rbi.org.in",
    "irdai.gov.in",
    "pfrda.org.in",
    "mca.gov.in",
    "incometax.gov.in",
    "epfindia.gov.in",
    "npscra.nsdl.co.in",
    "finmin.nic.in",
    # Depositories & Clearing
    "cdslindia.com",
    "nsdl.co.in",
    "nsccl.com",
    "icclindia.com",
    # Banks (public)
    "onlinesbi.sbi",
    "sbi.co.in",
    "bankofindia.co.in",
    "pnbindia.in",
    "unionbankofindia.co.in",
    "canarabank.com",
    # Banks (private)
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "yesbank.in",
    "kotak.com",
    "indusind.com",
    "federalbank.co.in",
    "idfcfirstbank.com",
    "bandhanbank.com",
    # Brokers / Investment platforms
    "zerodha.com",
    "kite.zerodha.com",
    "groww.in",
    "angelone.in",
    "icicidirect.com",
    "hdfcsec.com",
    "sbisec.co.in",
    "motilaloswal.com",
    "sharekhan.com",
    "upstox.com",
    "5paisa.com",
    "dhan.co",
    "fyers.in",
    "paytmmoney.com",
    "nuvama.com",
    # Mutual funds / AMCs
    "mutualfund.adityabirlacapital.com",
    "hdfcfund.com",
    "icicipruamc.com",
    "sbimf.com",
    "axismf.com",
    "mirae-asset.com",
    "nipponindiamf.com",
    "kotakmf.com",
    "franklintempletonindia.com",
    "miraeassetmf.co.in",
    # Insurance
    "licindia.in",
    "hdfcergo.com",
    "icicilombard.com",
    "starhealth.in",
    # KYC / Infrastructure
    "cvlkra.com",
    "karvykra.com",
    "camskra.com",
    "dotex.in",
    # Financial news (reference-grade only)
    "moneycontrol.com",
    "economictimes.com",
    "livemint.com",
    "business-standard.com",
    "bsepsu.com",
]

# Additional Indian payment, UPI, and civic portals relevant to FT-02
PAYMENT_AND_CIVIC_DOMAINS: list[str] = [
    "npci.org.in",
    "bhimupi.org.in",
    "phonepe.com",
    "paytm.com",
    "cred.club",
    "razorpay.com",
    "cashfree.com",
    "billdesk.com",
    "uidai.gov.in",
    "digilocker.gov.in",
    "cybercrime.gov.in",
    "sancharsaathi.gov.in",
]

# Trusted, but not used as brand tokens: "sbi"/"hdfc" prefixes would flag
# legitimate group companies. .bank.in is restricted to RBI-regulated banks.
_TRUSTED_NON_BRAND_DOMAINS: list[str] = [
    "sbi.bank.in",
    "hdfc.bank.in",
    "icici.bank.in",
    "axis.bank.in",
    "kotak.bank.in",
]

BRAND_DOMAINS: list[str] = list(dict.fromkeys(LEGITIMATE_DOMAINS + PAYMENT_AND_CIVIC_DOMAINS))
TRUSTED_DOMAINS: list[str] = BRAND_DOMAINS + _TRUSTED_NON_BRAND_DOMAINS
TRUSTED_DOMAIN_SET: set[str] = set(TRUSTED_DOMAINS)

# Brand labels that are also the start of ordinary words ("credit-...")
_GENERIC_BRANDS = {"cred"}

URL_SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "cutt.ly",
    "is.gd",
    "rebrand.ly",
    "shorturl.at",
    "t.me",
    "wa.me",
    "goo.gl",
    "ow.ly",
    "s.id",
    "lnkd.in",
    "amzn.to",
    "tiny.cc",
    "short.gy",
    "buff.ly",
}

HOSTED_PHISHING_PLATFORMS: set[str] = {
    "forms.gle",
    "web.app",
    "firebaseapp.com",
    "ngrok.io",
    "ngrok-free.app",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "blogspot.com",
    "workers.dev",
    "weebly.com",
    "wixsite.com",
    "duckdns.org",
    "trycloudflare.com",
}

HOSTED_PHISHING_URL_PREFIXES: tuple[str, ...] = (
    "docs.google.com/forms",
    "sites.google.com/",
)

HIGH_RISK_TLDS: set[str] = {
    "xyz",
    "top",
    "click",
    "loan",
    "buzz",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "zip",
    "mov",
    "shop",
    "info",
    "biz",
    "club",
    "online",
    "site",
    "icu",
    "vip",
    "work",
    "support",
}

# ---------------------------------------------------------------------------
# Detection thresholds
# ---------------------------------------------------------------------------
# Similarity band for typo-squat detection:
#   score >= UPPER_THRESHOLD  → exact / very-close match → NOT flagged
#     (assumed to be the real domain or a trivial variant we trust)
#   score >= LOWER_THRESHOLD  → close enough to be deceptive → FLAG
#   score <  LOWER_THRESHOLD  → too different to be a spoof → ignore
UPPER_THRESHOLD: float = 0.98   # treat as exact match
LOWER_THRESHOLD: float = 0.70   # minimum similarity to count as squatting
                                 # lowered 0.72→0.70 to catch same-brand/different-TLD
                                 # spoofs (e.g. groww.com vs groww.in)

# Minimum domain string length to bother checking (avoids short noise tokens)
MIN_DOMAIN_LEN: int = 6

# Comprehensive Latin-lookalike confusable map (ASCII digits + Cyrillic + Greek)
_CONFUSABLE_CHAR_MAP: dict[str, str] = {
    # ASCII leetspeak / digit lookalikes
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "8": "b",
    "@": "a",
    "!": "i",
    "|": "l",
    # Cyrillic lowercase lookalikes
    "а": "a",  # а
    "е": "e",  # е
    "о": "o",  # о
    "р": "p",  # р
    "с": "c",  # с
    "у": "y",  # у
    "х": "x",  # х
    "і": "i",  # і
    "ј": "j",  # ј
    "ѕ": "s",  # ѕ
    "һ": "h",  # һ
    "ԁ": "d",  # ԁ
    "к": "k",  # к
    "м": "m",  # м
    "т": "t",  # т
    "в": "b",  # в
    "н": "h",  # н
    # Greek lowercase lookalikes
    "α": "a",  # α
    "ε": "e",  # ε
    "ο": "o",  # ο
    "ρ": "p",  # ρ
    "ι": "i",  # ι
    "κ": "k",  # κ
    "ν": "v",  # ν
    "υ": "u",  # υ
    "χ": "x",  # χ
    # Latin dotless / extended
    "ı": "i",  # ı
}

_SUSPICIOUS_PATH_KEYWORDS = (
    "kyc",
    "e-kyc",
    "otp",
    "verify",
    "verification",
    "refund",
    "cashback",
    "claim",
    "login",
    "signin",
    "netbanking",
    "upi",
    "pin",
    "mpin",
    "tpin",
    "pan-update",
    "aadhaar",
    "suspend",
    "unblock",
    "unlock",
    "reward",
    "prize",
    "demat",
)

# Schemes written without "//" (javascript:..., mailto:...); "host:port/" is not one of them
_OPAQUE_SCHEME_RE = re.compile(
    r"^(?:javascript|vbscript|data|file|blob|about|intent|mailto|tel|sms|smsto):", re.IGNORECASE
)
_SCRIPT_SCHEMES = {"javascript", "vbscript", "data"}

_URL_FALLBACK_RE = re.compile(
    r"""(?:https?://[^\s<>"']+|www\.[^\s<>"']+)""",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Regex: captures http/https/ftp URLs and bare domain references
# ---------------------------------------------------------------------------
# Pattern 1: fully qualified URLs with scheme
_URL_WITH_SCHEME = re.compile(
    r"""
    (?:https?|ftp)://                  # scheme
    (?:[A-Za-z0-9\-._~:@!$&'()*+,;=%]+)  # authority + path + query
    [A-Za-z0-9/]                       # must end with an alnum or /
    """,
    re.VERBOSE | re.IGNORECASE,
)

# Pattern 2: bare domains that look like known TLDs (no scheme)
# We keep this conservative to avoid false positives on normal text.
_BARE_DOMAIN = re.compile(
    r"""
    (?<![@\w])                          # not preceded by @ (email address) or word char
    (?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+
    (?:com|in|org|net|gov\.in|co\.in|sbi|info|biz|io)
    (?=[/?#\s,;!)\]"']|$)              # followed by end or punctuation
    """,
    re.VERBOSE | re.IGNORECASE,
)

# Bare shortener links such as bit.ly/xyz
_BARE_SHORTENER_RE = re.compile(
    r"""(?<![@\w/.])((?:bit\.ly|tinyurl\.com|t\.me|wa\.me|rb\.gy|cutt\.ly|forms\.gle|is\.gd)/[^\s<>"')]+)""",
    re.IGNORECASE,
)

@dataclass
class StaticUrlEvaluation:
    normalized_url: str
    hostname: str
    effective_domain: Optional[str]
    score: float = 0.0
    # "analyzed" | "invalid_url" | "unsupported_scheme"; score is meaningful only when analyzed
    status: str = "analyzed"
    is_typosquat: bool = False
    is_homoglyph: bool = False
    is_punycode: bool = False
    is_shortener: bool = False
    is_raw_ip: bool = False
    is_hosted_phishing_platform: bool = False
    target_spoofed: Optional[str] = None
    similarity_score: float = 0.0
    reasons: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Extraction and normalisation
# ---------------------------------------------------------------------------

def extract_urls(text: str) -> list[str]:
    """
    Extract all URL strings from *text*.

    Finds:
    - Fully qualified URLs (http://, https://, ftp://)
    - Bare domain references that match common TLDs

    Parameters
    ----------
    text : str
        Raw input text (email body, social post, transcript, etc.)

    Returns
    -------
    list[str]
        Deduplicated list of raw URL / domain strings in order of appearance.
    """
    if not text:
        return []

    found: list[str] = []
    seen: set[str] = set()

    for match in _URL_WITH_SCHEME.finditer(text):
        url = match.group(0).rstrip(".,:;)")
        if url not in seen:
            found.append(url)
            seen.add(url)

    for match in _BARE_DOMAIN.finditer(text):
        url = match.group(0).rstrip(".,:;)")
        if url not in seen:
            found.append(url)
            seen.add(url)

    return found


def extract_urls_from_text(text: str) -> list[str]:
    """
    Extract each distinct link in *text* once, in full.

    `extract_urls` (Module 1's contract) reports domains and may return the same link
    as several fragments; here a fragment of an already-captured link is dropped.
    """
    if not text or not isinstance(text, str):
        return []
    spans: list[tuple[int, int]] = []
    found: list[tuple[int, str]] = []
    for pattern in (_URL_FALLBACK_RE, _BARE_SHORTENER_RE, _URL_WITH_SCHEME, _BARE_DOMAIN):
        for match in pattern.finditer(text):
            start, end = match.span()
            if any(s <= start < e for s, e in spans):
                continue
            spans.append((start, end))
            found.append((start, match.group(0).rstrip(".,:;)")))
    return list(dict.fromkeys(url for _, url in sorted(found) if url))


def normalize_url(url: str) -> str:
    """Trim, and default to https:// when no scheme is present."""
    raw = (url or "").strip()
    if not raw or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw) or _OPAQUE_SCHEME_RE.match(raw):
        return raw
    return f"https://{raw}"


def canonical_url_key(url: str) -> str:
    """Key under which equivalent spellings of one URL are analysed only once."""
    norm = normalize_url(url)
    try:
        parsed = urlparse(norm)
        host, port = (parsed.hostname or "").rstrip("."), parsed.port
    except ValueError:
        return norm
    if not host:
        return norm
    default = {"http": 80, "https": 443}.get(parsed.scheme.lower())
    netloc = host + (f":{port}" if port and port != default else "")
    if parsed.username or parsed.password:
        netloc = f"{parsed.username or ''}:{parsed.password or ''}@{netloc}"
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme.lower()}://{netloc}{parsed.path or '/'}{query}"


def decode_idna_hostname(hostname: str) -> tuple[str, bool, bool]:
    """
    Decode punycode labels to Unicode to detect IDN homograph attacks.
    Returns (unicode_hostname, is_punycode, has_non_ascii_chars).
    """
    host = (hostname or "").strip().lower().rstrip(".")
    is_punycode = any(label.startswith("xn--") for label in host.split("."))
    unicode_host = host
    if is_punycode:
        try:
            unicode_host = host.encode("ascii").decode("idna")
        except Exception:
            unicode_host = host
    has_non_ascii = any(ord(ch) > 127 for ch in unicode_host)
    return unicode_host, is_punycode, has_non_ascii


def to_confusable_skeleton(domain: str) -> str:
    """Fold Unicode/Cyrillic/Greek and ASCII lookalikes into a Latin skeleton."""
    norm = unicodedata.normalize("NFKC", domain.lower())
    norm = norm.replace("vv", "w").replace("rn", "m")
    chars = [_CONFUSABLE_CHAR_MAP.get(ch, ch) for ch in norm]
    folded = "".join(chars)
    # Strip combining marks
    folded = unicodedata.normalize("NFKD", folded)
    return "".join(ch for ch in folded if not unicodedata.combining(ch))


def get_effective_domain(url: str) -> str | None:
    """
    Parse *url* and return its effective registrable domain.

    Handles:
    - Full URLs:  'https://secure.sebii.gov.in/kyc?ref=123' → 'sebii.gov.in'
    - Bare domains: 'zer0dha.com' → 'zer0dha.com'
    - IP addresses: returned as-is ('192.168.1.1')

    Parameters
    ----------
    url : str
        A raw URL or bare domain string.

    Returns
    -------
    str | None
        The registrable domain (lowercase), or None if parsing fails.
    """
    if not url:
        return None

    # Ensure the URL has a scheme so urlparse works correctly
    url_to_parse = url if re.match(r"[a-z]+://", url, re.IGNORECASE) else f"http://{url}"

    try:
        parsed = urlparse(url_to_parse)
        hostname = (parsed.hostname or "").rstrip(".")
    except Exception as exc:  # noqa: BLE001
        log.debug("urlparse failed for %r: %s", url, exc)
        return None

    if not hostname:
        return None

    # Strip brackets from IPv6 literals
    hostname = hostname.strip("[]")

    # Raw IP addresses — return as-is
    if is_raw_ip(hostname):
        return hostname

    # Lowercase and strip www prefix
    hostname = re.sub(r"^www\d*\.", "", hostname.lower())

    # Extract the registrable domain.
    # We handle the compound TLDs used in India:
    # .gov.in | .co.in | .org.in | .net.in | .edu.in | .ac.in
    # plus the RBI-restricted .bank.in / .fin.in zones.
    _COMPOUND_TLDS = re.compile(
        r"(?:(?:gov|co|org|net|edu|ac|nic|res|mil)\.(?:in|org)|(?:bank|fin)\.in)$"
    )
    parts = hostname.split(".")

    if len(parts) < 2:
        return hostname  # single-label — return raw

    # Check for known compound TLDs (e.g. gov.in, co.in)
    candidate_suffix = ".".join(parts[-2:])
    if _COMPOUND_TLDS.search(candidate_suffix):
        # Registrable domain = label before the compound TLD
        # e.g. ['secure', 'sebii', 'gov', 'in'] → 'sebii.gov.in'
        if len(parts) >= 3:
            return ".".join(parts[-3:])
        else:
            return hostname

    # Standard case: last two labels = registrable domain
    return ".".join(parts[-2:])


def is_raw_ip(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Typosquat detection
# ---------------------------------------------------------------------------

def score_against_whitelist(domain: str) -> tuple[str, float]:
    """
    Find the most similar whitelisted domain to *domain* and return
    (best_match, similarity_score).

    The comparison is done on two levels:
    1. The raw domain string (catches character insertions/deletions).
    2. The confusable skeleton (catches digit and Unicode lookalikes).

    The higher of the two scores is returned.

    Parameters
    ----------
    domain : str
        The domain to check (already lowercased).

    Returns
    -------
    tuple[str, float]
        (best_matching_whitelist_domain, similarity_score ∈ [0.0, 1.0])
    """
    return _closest_domain(domain, LEGITIMATE_DOMAINS)


def _closest_domain(domain: str, candidates: list[str]) -> tuple[str, float]:
    best_match, best_score = "", 0.0
    skeleton = to_confusable_skeleton(domain)
    for legit in candidates:
        similarity = max(
            difflib.SequenceMatcher(None, domain, legit, autojunk=False).ratio(),
            difflib.SequenceMatcher(None, skeleton, to_confusable_skeleton(legit), autojunk=False).ratio(),
        )
        if similarity > best_score:
            best_match, best_score = legit, similarity
    return best_match, best_score


def is_typosquat(
    domain: str,
    best_match: str,
    score: float,
    *,
    lower_threshold: float = LOWER_THRESHOLD,
    upper_threshold: float = UPPER_THRESHOLD,
) -> bool:
    """
    Decide whether *domain* is a typo-squat of *best_match*.

    The deception window is:  lower_threshold <= score < upper_threshold

    - score >= upper_threshold -> treat as the legitimate domain (exact / trivial match)
    - lower_threshold <= score < upper_threshold -> suspicious: close enough to
      deceive a casual reader but not actually the real domain
    - score < lower_threshold -> not similar enough to be a deliberate spoof

    Additional checks applied regardless of the score band:
    - If *domain* is an exact match for any whitelisted domain -> not a spoof.
    - If *domain* is a raw IP address -> always flag (IP domains impersonating
      a known brand are inherently suspicious).
    - If *domain* normalises (after homoglyph substitution) to a whitelisted
      domain but is not literally that domain -> FLAG as homoglyph attack.

    Parameters
    ----------
    domain          : The candidate domain.
    best_match      : The closest whitelisted domain (from score_against_whitelist).
    score           : The similarity score (0-1).
    lower_threshold : Minimum score to consider as deceptive.
    upper_threshold : Score at/above which we treat as genuine.

    Returns
    -------
    bool
        True if the domain is deemed a typo-squat.
    """
    if domain in TRUSTED_DOMAIN_SET:
        return False
    if is_raw_ip(domain):  # numeric address hides who is behind it
        return True
    if to_confusable_skeleton(domain) in TRUSTED_DOMAIN_SET:
        return True
    if find_impersonated_brand(domain, LEGITIMATE_DOMAINS) is not None:
        return True
    return lower_threshold <= score < upper_threshold


def find_impersonated_brand(domain: str, brand_domains: list[str]) -> str | None:
    """
    Return the trusted domain whose brand name is embedded in *domain*'s first label.

    Long phishing names ('sebi-secure-verify.co', 'nse-india-kyc.info') dilute the
    similarity score because the brand is only a small part of the string, so the
    brand token is matched as a prefix or after a hyphen. For brands of 7+ letters
    the 3-letter stem followed by a hyphen also counts ('nse-' for 'nseindia').
    """
    label = domain.split(".")[0].lower()
    for legit in brand_domains:
        brand = legit.split(".")[0].lower()
        if len(brand) < 3 or label == brand:
            continue
        prefixed = label.startswith(brand + "-") if brand in _GENERIC_BRANDS else label.startswith(brand)
        if prefixed or f"-{brand}" in label:
            return legit
        if len(brand) >= 7 and (label.startswith(brand[:3] + "-") or f"-{brand[:3]}-" in label):
            return legit
    return None


# ---------------------------------------------------------------------------
# Static risk evaluation
# ---------------------------------------------------------------------------

def evaluate_url_static(url: str) -> StaticUrlEvaluation:
    """
    Perform static lexical, typosquat, Unicode homoglyph, shortener, hosted-phish,
    and structural risk evaluation on a single URL.
    """
    norm_url = normalize_url(url)
    try:
        parsed = urlparse(norm_url)
        _ = parsed.port  # raises ValueError when out of range
    except ValueError:
        return StaticUrlEvaluation(
            norm_url, "", None, status="invalid_url", reasons=["Malformed URL; it could not be analysed."]
        )
    scheme = parsed.scheme.lower()
    if scheme in _SCRIPT_SCHEMES:
        return StaticUrlEvaluation(
            norm_url, "", None, score=0.70,
            reasons=[f"Link uses the '{scheme}:' scheme, which can run code or show a fake page."],
        )
    if scheme not in ("http", "https"):
        return StaticUrlEvaluation(
            norm_url, "", None, status="unsupported_scheme",
            reasons=[f"Links of type '{scheme}:' are not supported; no risk assessment was made."],
        )
    raw_host = (parsed.hostname or "").lower().strip("[]").rstrip(".")
    unicode_host, is_punycode, has_non_ascii = decode_idna_hostname(raw_host)
    eff_domain = get_effective_domain(norm_url)
    unicode_eff_domain = get_effective_domain(f"https://{unicode_host}") if unicode_host else eff_domain

    ev = StaticUrlEvaluation(
        normalized_url=norm_url,
        hostname=raw_host,
        effective_domain=eff_domain,
        is_punycode=is_punycode,
    )

    if not raw_host:
        ev.status = "invalid_url"
        ev.reasons.append("Malformed URL without a valid hostname.")
        return ev

    # 1. Embedded credentials (@-spoofing)
    if parsed.username or parsed.password:
        ev.score = max(ev.score, 0.85)
        ev.reasons.append("URL contains embedded credentials (@ authority spoofing).")

    # 2. Raw IP address host
    if is_raw_ip(raw_host):
        ev.is_raw_ip = True
        ev.score = max(ev.score, 0.85)
        ev.reasons.append(f"URL uses a raw IP address ({raw_host}) instead of a registered domain.")
        return ev

    # Exact trusted domain match check (only if NOT non-ASCII/punycode)
    host_no_www = re.sub(r"^www\d*\.", "", raw_host)
    is_exact_trusted = (
        not is_punycode
        and not has_non_ascii
        and (
            (eff_domain in TRUSTED_DOMAIN_SET)
            or (host_no_www in TRUSTED_DOMAIN_SET)
        )
    )

    # 3. Unicode / IDN Homoglyph & Punycode Detection
    skeleton_domain = to_confusable_skeleton(unicode_eff_domain or unicode_host)
    skeleton_host = to_confusable_skeleton(re.sub(r"^www\d*\.", "", unicode_host))

    if is_punycode or has_non_ascii:
        ev.score = max(ev.score, 0.65)
        if is_punycode:
            ev.reasons.append(
                f"Internationalized / Punycode domain detected ('{raw_host}' -> '{unicode_host}')."
            )
        else:
            ev.reasons.append(
                f"Non-ASCII internationalized domain detected ('{raw_host}')."
            )
        if skeleton_domain in TRUSTED_DOMAIN_SET or skeleton_host in TRUSTED_DOMAIN_SET:
            target = skeleton_domain if skeleton_domain in TRUSTED_DOMAIN_SET else skeleton_host
            ev.is_homoglyph = True
            ev.is_typosquat = True
            ev.target_spoofed = target
            ev.similarity_score = 0.99
            ev.score = max(ev.score, 0.95)
            ev.reasons.append(
                f"CRITICAL IDN HOMOGLYPH ATTACK: '{unicode_host}' visually mimics trusted domain '{target}' using non-Latin characters."
            )

    # 4. ASCII Homoglyph & Brand Typosquat Detection (against TRUSTED_DOMAINS)
    if not is_exact_trusted and eff_domain and not ev.is_homoglyph:
        if skeleton_domain in TRUSTED_DOMAIN_SET and eff_domain not in TRUSTED_DOMAIN_SET:
            ev.is_homoglyph = True
            ev.is_typosquat = True
            ev.target_spoofed = skeleton_domain
            ev.similarity_score = round(
                difflib.SequenceMatcher(None, eff_domain, skeleton_domain, autojunk=False).ratio(), 4
            )
            ev.score = max(ev.score, 0.90)
            ev.reasons.append(
                f"Homoglyph spoof detected: '{eff_domain}' mimics '{skeleton_domain}' via lookalike characters."
            )
        else:
            trusted_effs = list(
                dict.fromkeys(get_effective_domain(d) or d for d in BRAND_DOMAINS)
            )
            best_match, best_sim = _closest_domain(eff_domain, trusted_effs)
            # e.g. sebi.gov.in.evil.xyz or kyc-sebi.evil.xyz
            subdomain_labels = [p for p in host_no_www.removesuffix(eff_domain).split(".") if p]
            brand_spoof_target = find_impersonated_brand(eff_domain, trusted_effs) or next(
                (
                    legit
                    for legit in trusted_effs
                    for part in subdomain_labels
                    if len(legit.split(".")[0]) >= 3 and part.endswith(legit.split(".")[0])
                ),
                None,
            )

            if brand_spoof_target is not None:
                ev.is_typosquat = True
                ev.target_spoofed = brand_spoof_target
                ev.similarity_score = round(max(best_sim, 0.80), 4)
                ev.score = max(ev.score, 0.85)
                ev.reasons.append(
                    f"Brand impersonation domain: '{raw_host}' embeds trusted brand '{brand_spoof_target}'."
                )
            elif len(eff_domain) >= MIN_DOMAIN_LEN and LOWER_THRESHOLD <= best_sim < UPPER_THRESHOLD:
                ev.is_typosquat = True
                ev.target_spoofed = best_match
                ev.similarity_score = round(best_sim, 4)
                ev.score = max(ev.score, 0.82)
                ev.reasons.append(
                    f"Typosquatting detected: '{eff_domain}' closely resembles '{best_match}' (similarity {best_sim:.2f})."
                )

    # 5. URL Shortener Detection (closes Module 1 blind spot)
    if eff_domain in URL_SHORTENERS or host_no_www in URL_SHORTENERS:
        ev.is_shortener = True
        ev.score = max(ev.score, 0.45)
        ev.reasons.append(
            f"Shortened/opaque link service ('{eff_domain or host_no_www}') obscures final destination."
        )

    # 6. Hosted Phishing Platform Detection (Google Forms, Firebase, ngrok, etc.)
    host_and_path = f"{host_no_www}{parsed.path}".lower()
    if (
        eff_domain in HOSTED_PHISHING_PLATFORMS
        or host_no_www in HOSTED_PHISHING_PLATFORMS
        or any(host_and_path.startswith(prefix) for prefix in HOSTED_PHISHING_URL_PREFIXES)
    ):
        ev.is_hosted_phishing_platform = True
        ev.score = max(ev.score, 0.45)
        ev.reasons.append(
            f"Hosted on free/ephemeral web platform ('{host_no_www}') frequently abused for credential/KYC phishing."
        )

    # 7. High-risk TLD check
    tld = raw_host.rsplit(".", 1)[-1] if "." in raw_host else ""
    if not is_exact_trusted and tld in HIGH_RISK_TLDS:
        ev.score = min(1.0, max(ev.score, 0.30) + 0.12)
        ev.reasons.append(f"Uses high-abuse top-level domain '.{tld}'.")

    # 8. Suspicious path / query lures (KYC, OTP, refund, login, etc.)
    path_query = f"{parsed.path} {parsed.query}".lower()
    matched_path_kw = [kw for kw in _SUSPICIOUS_PATH_KEYWORDS if kw in path_query]
    if not is_exact_trusted and matched_path_kw:
        boost = 0.25 if (ev.is_hosted_phishing_platform or ev.is_shortener or tld in HIGH_RISK_TLDS) else 0.15
        ev.score = min(1.0, max(ev.score, 0.25) + boost)
        ev.reasons.append(
            f"Suspicious financial/credential path keywords: {', '.join(sorted(set(matched_path_kw))[:5])}."
        )

    # 9. Excessive subdomains (e.g., secure.login.sebi.gov.in.evil.xyz)
    if not is_exact_trusted and len(host_no_www.split(".")) >= 4:
        ev.score = min(1.0, ev.score + 0.12)
        ev.reasons.append(f"Deeply nested subdomain structure ({host_no_www}).")

    # 10. Plain HTTP on non-trusted link with credential/payment cues
    if parsed.scheme == "http" and not is_exact_trusted and matched_path_kw:
        ev.score = min(1.0, ev.score + 0.10)
        ev.reasons.append("Uses unencrypted HTTP for a credential or payment-related URL.")

    ev.score = round(min(1.0, ev.score), 4)
    return ev


# ---------------------------------------------------------------------------
# Domain age
# ---------------------------------------------------------------------------

def _parse_iso_datetime(dt_str: str) -> Optional[datetime]:
    if not dt_str:
        return None
    cleaned = dt_str.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _rdap_domain_age(domain: str, timeout: float = 3.5) -> Optional[int]:
    """Lightweight RDAP fallback (faster and cleaner than raw port-43 WHOIS on free tiers)."""
    try:
        req = urllib.request.Request(
            f"https://rdap.org/domain/{domain}",
            headers={"User-Agent": "TrustForge-Scanner/1.0", "Accept": "application/rdap+json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read(131072).decode("utf-8", errors="replace"))
        for event in data.get("events", []):
            action = (event.get("eventAction") or "").lower()
            if action in ("registration", "registered"):
                dt = _parse_iso_datetime(event.get("eventDate", ""))
                if dt is not None:
                    age = (datetime.now(timezone.utc) - dt).days
                    return max(0, age)
    except Exception as exc:
        log.debug("RDAP lookup failed for %s: %s", domain, exc)
    return None


def _whois_domain_age(domain: str) -> Optional[int]:
    try:
        import whois  # type: ignore

        w = whois.whois(domain)
        creation_date = w.creation_date
        if not creation_date:
            return None
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if isinstance(creation_date, str):
            creation_date = _parse_iso_datetime(creation_date)
        if not isinstance(creation_date, datetime):
            return None
        now = datetime.now(creation_date.tzinfo) if creation_date.tzinfo else datetime.now()
        return max(0, (now - creation_date).days)
    except Exception as exc:
        log.debug("WHOIS lookup failed for %s: %s", domain, exc)
        return None


# Domain age cache: avoids repeated lookups and registry rate limits
_DOMAIN_AGE_CACHE: dict[str, tuple[float, Optional[int], str]] = {}
_CACHE_TTL_SECONDS = 3600.0
_FAILURE_TTL_SECONDS = 300.0
_MAX_CACHE_ENTRIES = 2048
# A lookup that outlives its deadline is abandoned, not joined; this caps how many can linger.
_LOOKUP_SLOTS = threading.BoundedSemaphore(8)
_LOOKUP_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def _run_with_deadline(func: Callable[[], Optional[int]], seconds: float) -> Optional[int]:
    """Run *func* in a daemon thread and stop waiting after *seconds*, whatever it is doing."""
    if seconds <= 0 or not _LOOKUP_SLOTS.acquire(blocking=False):
        return None
    result: list[Optional[int]] = []

    def _worker() -> None:
        try:
            result.append(func())
        except Exception as exc:
            log.debug("Domain age lookup failed: %s", exc)
        finally:
            _LOOKUP_SLOTS.release()

    thread = threading.Thread(target=_worker, daemon=True, name="domain-age")
    thread.start()
    thread.join(seconds)
    return result[0] if result else None


def lookup_domain_age_safe(
    domain: Optional[str],
    *,
    timeout: float = 4.0,
) -> tuple[Optional[int], str]:
    """
    Domain age via RDAP then WHOIS. *timeout* bounds the whole call, not each step.
    Returns (age_days or None, 'known' | 'unknown' | 'no_domain'); a failed lookup is
    'unknown' and never 0 days, so it cannot look like a newly registered domain.
    """
    if not domain or not domain.strip():
        return None, "no_domain"
    dom = domain.strip().lower().rstrip(".")
    try:
        dom = dom.encode("idna").decode("ascii")
    except UnicodeError:
        return None, "unknown"
    if is_raw_ip(dom) or not _LOOKUP_DOMAIN_RE.match(dom):
        return None, "unknown"

    cached = _DOMAIN_AGE_CACHE.get(dom)
    if cached:
        ttl = _CACHE_TTL_SECONDS if cached[2] == "known" else _FAILURE_TTL_SECONDS
        if time.time() - cached[0] < ttl:
            return cached[1], cached[2]

    deadline = time.monotonic() + timeout
    age = _run_with_deadline(lambda: _rdap_domain_age(dom, timeout=timeout / 2), timeout / 2)
    if age is None:
        age = _run_with_deadline(lambda: _whois_domain_age(dom), deadline - time.monotonic())

    status = "known" if age is not None else "unknown"
    if len(_DOMAIN_AGE_CACHE) >= _MAX_CACHE_ENTRIES:
        _DOMAIN_AGE_CACHE.clear()
    _DOMAIN_AGE_CACHE[dom] = (time.time(), age, status)
    return age, status
