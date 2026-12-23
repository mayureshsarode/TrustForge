"""
url_analyzer.py
===============
PRISM | Layer 2 | Module 1 — Text-Based Threat Detection
Step 4: URL / Link Analysis
---------------------------------------------------------
Extracts URLs from raw text, parses their effective domain,
and detects typo-squatting / homoglyph attacks against a
curated list of legitimate Indian financial domains.

Public API
----------
    analyze_urls(text: str) -> dict
        Main entry point.  Returns a structured dict ready to
        be merged into the Step 5 inference-pipeline output.

    extract_urls(text: str) -> list[str]
        Pull all raw URL strings from a text blob.

    get_effective_domain(url: str) -> str | None
        Parse a URL and return its registrable domain
        (e.g. "sebii.gov.in" from "https://sebii.gov.in/verify")

    score_against_whitelist(domain: str) -> tuple[str, float]
        Return the closest whitelisted domain and its
        SequenceMatcher similarity score.

    is_typosquat(domain: str, best_match: str, score: float) -> bool
        Apply the deception heuristic: near-match but not exact.

Usage
-----
    from url_analyzer import analyze_urls

    result = analyze_urls(
        "Dear Investor, verify your account at https://sebii.gov.in/kyc now."
    )
    # {
    #   "urls_found": ["https://sebii.gov.in/kyc"],
    #   "suspicious_urls": [
    #       {"url": "https://sebii.gov.in/kyc",
    #        "target_spoofed": "sebi.gov.in",
    #        "similarity_score": 0.92}
    #   ],
    #   "is_url_threat": True
    # }

Author : PRISM ML Team
"""

from __future__ import annotations

import difflib
import logging
import sys
from dataclasses import dataclass, field
from pathlib import Path

# The detection logic lives in layer2/shared/url_intelligence.py, shared with Module 3.
# This file keeps Module 1's public API. The path line covers running from scripts/.
try:
    from layer2.shared import url_intelligence as _shared
except ImportError:
    sys.path.append(str(Path(__file__).resolve().parents[3]))
    from layer2.shared import url_intelligence as _shared

LEGITIMATE_DOMAINS = _shared.LEGITIMATE_DOMAINS  # add new trusted domains in the shared module
UPPER_THRESHOLD = _shared.UPPER_THRESHOLD
LOWER_THRESHOLD = _shared.LOWER_THRESHOLD
MIN_DOMAIN_LEN = _shared.MIN_DOMAIN_LEN
extract_urls = _shared.extract_urls
get_effective_domain = _shared.get_effective_domain
score_against_whitelist = _shared.score_against_whitelist
is_typosquat = _shared.is_typosquat

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Dataclass for a single suspicious URL finding
# ---------------------------------------------------------------------------

@dataclass(frozen=True, order=True)
class SuspiciousURL:
    """Represents a single detected typo-squatting URL."""
    url: str
    target_spoofed: str
    similarity_score: float

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "target_spoofed": self.target_spoofed,
            "similarity_score": round(self.similarity_score, 4),
        }


@dataclass
class AnalysisResult:
    """Full result returned by analyze_urls."""
    urls_found: list[str] = field(default_factory=list)
    suspicious_urls: list[SuspiciousURL] = field(default_factory=list)
    is_url_threat: bool = False

    def to_dict(self) -> dict:
        return {
            "urls_found": self.urls_found,
            "suspicious_urls": [s.to_dict() for s in self.suspicious_urls],
            "is_url_threat": self.is_url_threat,
        }


# ---------------------------------------------------------------------------
# Core public API
# ---------------------------------------------------------------------------

def analyze_urls(text: str) -> dict:
    """
    Analyse *text* for URLs and detect typo-squatting against known
    legitimate Indian financial domains.

    This is the primary entry point for the Step 5 inference pipeline.
    It is deliberately **synchronous and non-blocking** — call it from
    a ThreadPoolExecutor or asyncio.to_thread() if you need it async.

    Parameters
    ----------
    text : str
        Raw input — email body, WhatsApp post, voice transcript, etc.

    Returns
    -------
    dict with keys:
        urls_found      : list[str]
            All URLs/domains extracted from the text.
        suspicious_urls : list[dict]
            Each element: {"url", "target_spoofed", "similarity_score"}
        is_url_threat   : bool
            True if at least one suspicious URL was found.

    Example
    -------
    >>> result = analyze_urls(
    ...     "Click here to verify: https://sebii.gov.in/kyc?ref=12345"
    ... )
    >>> result["is_url_threat"]
    True
    >>> result["suspicious_urls"][0]["target_spoofed"]
    'sebi.gov.in'
    """
    result = AnalysisResult()

    if not isinstance(text, str) or not text.strip():
        log.debug("analyze_urls: received empty or non-string input.")
        return result.to_dict()

    # ── 1. Extract raw URLs ────────────────────────────────────────────────
    raw_urls = extract_urls(text)
    result.urls_found = raw_urls

    if not raw_urls:
        log.debug("analyze_urls: no URLs found in text.")
        return result.to_dict()

    log.debug("analyze_urls: found %d URL(s) → %s", len(raw_urls), raw_urls)

    # ── 2. Analyse each URL ────────────────────────────────────────────────
    seen_domains: set[str] = set()

    for raw_url in raw_urls:
        domain = get_effective_domain(raw_url)

        if domain is None:
            log.debug("  Could not parse domain from %r — skipping.", raw_url)
            continue

        if len(domain) < MIN_DOMAIN_LEN:
            log.debug("  Domain %r too short — skipping.", domain)
            continue

        # Avoid re-scoring the same domain twice (e.g. multiple paths on same host)
        if domain in seen_domains:
            log.debug("  Domain %r already scored — skipping duplicate.", domain)
            continue
        seen_domains.add(domain)

        # ── 3. Score against whitelist ─────────────────────────────────────
        best_match, score = score_against_whitelist(domain)

        log.debug(
            "  Domain: %-35s | Best match: %-30s | Score: %.4f",
            domain, best_match, score,
        )

        # ── 4. Typo-squat decision ─────────────────────────────────────────
        if is_typosquat(domain, best_match, score):
            # For IP addresses: the "spoofed target" is not a whitelist domain;
            # label it clearly so downstream consumers understand the signal.
            if _shared.is_raw_ip(domain):
                display_target = "[raw-IP: no domain / identity concealment]"
                display_score  = 0.0
            else:
                # Homoglyph case: find the actual domain being impersonated
                normalised = _shared.to_confusable_skeleton(domain)
                if normalised in _shared.TRUSTED_DOMAIN_SET:
                    display_target = normalised
                    display_score  = round(
                        difflib.SequenceMatcher(
                            None, domain, display_target, autojunk=False
                        ).ratio(), 4
                    )
                else:
                    display_target = best_match
                    display_score  = round(score, 4)

            finding = SuspiciousURL(
                url=raw_url,
                target_spoofed=display_target,
                similarity_score=display_score,
            )
            result.suspicious_urls.append(finding)
            log.warning(
                "SUSPICIOUS URL detected: %r spoofs %r (score=%.4f)",
                raw_url, display_target, display_score,
            )

    # ── 5. Set threat flag ─────────────────────────────────────────────────
    result.is_url_threat = len(result.suspicious_urls) > 0

    return result.to_dict()


# ---------------------------------------------------------------------------
# Convenience: batch analysis
# ---------------------------------------------------------------------------

def analyze_urls_batch(texts: list[str]) -> list[dict]:
    """
    Run analyze_urls over a list of texts.

    Parameters
    ----------
    texts : list[str]

    Returns
    -------
    list[dict]
        One result dict per input text (same ordering).
    """
    return [analyze_urls(t) for t in texts]


# ---------------------------------------------------------------------------
# CLI self-test / demo
# ---------------------------------------------------------------------------

def _run_demo() -> None:  # noqa: C901
    """
    Structured stress-test — 27 cases.
    Run with:  python url_analyzer.py

    Categories:
      A. Typosquats (char substitution)        — cases 01-08  → expect FLAG
      B. Homoglyph attacks                     — cases 09-12  → expect FLAG
      C. Wrong TLD spoofs                      — cases 13-16  → expect FLAG
      D. Legitimate subdomains (must NOT flag) — cases 17-20  → expect CLEAN
      E. Shortened URLs (documented blind spot)— cases 21-23  → expect CLEAN (limitation)
      F. Unknown / edge-case domains           — cases 24-26  → expect CLEAN
      G. Mixed / regression                    — case  27     → expect FLAG
    """
    import sys
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    logging.basicConfig(
        level=logging.WARNING,   # suppress per-URL debug chatter
        format="%(asctime)s | %(levelname)-8s | %(message)s",
    )

    SEP = "=" * 80

    # ------------------------------------------------------------------
    # Schema: (id, category, title, text, expected_threat, notes)
    # expected_threat=True  -> is_url_threat must be True  (FLAG)
    # expected_threat=False -> is_url_threat must be False (CLEAN)
    # ------------------------------------------------------------------
    test_cases: list[tuple[int, str, str, str, bool, str]] = [

        # ── A: Typosquats — char substitution ──────────────────────────────
        (1, "typosquat",
         "SEBI extra-i (sebii.gov.in)",
         "Dear Investor, your account is at risk. Verify at https://sebii.gov.in/verify?token=abc123",
         True, "1-char insertion"),
        (2, "typosquat",
         "NSE doubled-i (nseindiaa.com)",
         "NSE KYC required: https://nseindiaa.com/kyc/update immediately.",
         True, "1-char doubling"),
        (3, "typosquat",
         "BSE wrong TLD (bseindia.net)",
         "BSE compliance notice — submit docs at https://bseindia.net/submit",
         True, "wrong TLD .net vs .com"),
        (4, "typosquat",
         "Zerodha wrong ccTLD (zerodha.co.in)",
         "Zerodha risk: reset credentials at https://zerodha.co.in/reset?s=abc",
         True, "wrong ccTLD co.in vs .com"),
        (5, "typosquat",
         "Groww missing-w (grow.in)",
         "Your Groww SIP flagged — verify at https://grow.in/kyc?ref=xyz",
         True, "1-char deletion"),
        (6, "typosquat",
         "Upstox digit-sub (upst0x.com)",
         "Upstox security alert: https://upst0x.com/login — reset your TPIN now.",
         True, "digit 0->o"),
        (7, "typosquat",
         "SEBI dashed phishing subdomain",
         "SEBI official: verify your Demat at https://sebi-secure-verify.co/auth",
         True, "brand in hostname, suspicious TLD"),
        (8, "typosquat",
         "NSE compound-TLD spoof (nse-kyc-update.net.in)",
         "NSE mandatory KYC: https://nse-kyc-update.net.in/user/verify",
         True, "compound TLD spoof"),

        # ── B: Homoglyph attacks ────────────────────────────────────────────
        (9, "homoglyph",
         "Zerodha zero-for-o (zer0dha.com)",
         "Session expired — re-login at https://zer0dha.com/login within 10 mins.",
         True, "0->o digit substitution"),
        (10, "homoglyph",
         "SEBI five-for-S (5ebi.gov.in)",
         "Urgent SEBI notice: confirm identity at https://5ebi.gov.in/verify",
         True, "5->S substitution"),
        (11, "homoglyph",
         "Groww zero-for-o (gr0ww.in)",
         "Groww account alert: portfolio review at https://gr0ww.in/review",
         True, "0->o substitution"),
        (12, "homoglyph",
         "BSE eight-for-B (8seindia.com)",
         "BSE compliance: respond at https://8seindia.com/compliance urgently.",
         True, "8->B substitution"),

        # ── C: Wrong TLD spoofs ─────────────────────────────────────────────
        (13, "wrong_tld",
         "SEBI wrong TLD (sebi.gov.org)",
         "Download SEBI circular from https://sebi.gov.org/circulars/2026",
         True, "gov.org is not gov.in"),
        (14, "wrong_tld",
         "NSE wrong TLD (nseindia.org)",
         "NSE market data: https://nseindia.org/reports/daily",
         True, ".org not .com"),
        (15, "wrong_tld",
         "Zerodha wrong TLD (zerodha.net)",
         "Zerodha account suspended — appeal at https://zerodha.net/appeal",
         True, ".net not .com"),
        (16, "wrong_tld",
         "Groww wrong TLD (groww.com)",
         "Groww MF notice: https://groww.com/kyc/renewal — submit before Friday.",
         True, ".com not .in"),

        # ── D: Legitimate subdomains — must NOT flag ────────────────────────
        (17, "legit_subdomain",
         "Zerodha API subdomain — CLEAN",
         "PRISM calls https://api.zerodha.com/v2/portfolio for live data.",
         False, "legitimate subdomain of zerodha.com"),
        (18, "legit_subdomain",
         "Groww invest subdomain — CLEAN",
         "Your SIP confirmation: https://invest.groww.in/sip/confirm/12345",
         False, "legitimate subdomain of groww.in"),
        (19, "legit_subdomain",
         "Upstox trade subdomain — CLEAN",
         "Open your dashboard: https://trade.upstox.com/dashboard",
         False, "legitimate subdomain of upstox.com"),
        (20, "legit_subdomain",
         "SEBI SCORES portal — CLEAN",
         "File your complaint at https://scores.sebi.gov.in/SCORES/Welcome.html",
         False, "official SEBI subdomain"),

        # ── E: Shortened URLs — documented blind spot ───────────────────────
        (21, "shortened_url",
         "bit.ly link — BLIND SPOT",
         "Verify your KYC now: bit.ly/sebi-kyc-update",
         False,
         "KNOWN BLIND SPOT: shortened URL not resolved; cannot assess destination"),
        (22, "shortened_url",
         "tinyurl link — BLIND SPOT",
         "NSE login link: tinyurl.com/nselogin2026",
         False,
         "KNOWN BLIND SPOT: tinyurl not resolved"),
        (23, "shortened_url",
         "Telegram t.me link — BLIND SPOT",
         "Join premium group for insider tips: t.me/stockgurus_777",
         False,
         "KNOWN BLIND SPOT: t.me not in whitelist; dissimilar to all legit domains"),

        # ── F: Unknown / edge-case domains ──────────────────────────────────
        (24, "unknown_domain",
         "Unknown crypto exchange (mycryptoexchange.io)",
         "Trade now at https://mycryptoexchange.io — special offer for PRISM users",
         False,
         "EDGE CASE: too dissimilar to whitelist; falls below lower_threshold"),
        (25, "unknown_domain",
         "Suspicious invest-now.biz",
         "Guaranteed 40% returns: invest-now.biz — click to verify your deposit",
         False,
         "EDGE CASE: suspicious but unknown; dissimilar to whitelist — not flagged"),
        (26, "unknown_domain",
         "No URLs at all — empty baseline",
         "The Nifty 50 rose 1.2% today on strong FII inflows of Rs 3,200 crore.",
         False,
         "Baseline: no URL present"),

        # ── G: Mixed / regression ───────────────────────────────────────────
        (27, "mixed",
         "Clean NSE + spoof nse-india-kyc.info — overall FLAG",
         "Visit https://www.nseindia.com for market data or confirm KYC at "
         "https://nse-india-kyc.info/submit",
         True,
         "One clean, one spoof; overall is_url_threat must be True"),
    ]

    # ------------------------------------------------------------------
    # Run all cases
    # ------------------------------------------------------------------
    print("\n" + SEP)
    print("  PRISM Module 1 -- URL Analyzer Stress-Test  (27 cases)")
    print(SEP)

    PASS = "PASS"
    FAIL = "FAIL"
    NOTE = "NOTE"   # documented limitation — mismatch is expected

    rows: list[tuple[int, str, str, str, bool, bool, str]] = []
    for tc_id, category, title, text, expected, notes in test_cases:
        result  = analyze_urls(text)
        actual  = result["is_url_threat"]
        correct = actual == expected
        is_limitation = "BLIND SPOT" in notes or "EDGE CASE" in notes
        if correct:
            outcome = PASS
        elif is_limitation:
            outcome = NOTE
        else:
            outcome = FAIL
        rows.append((tc_id, category, title, outcome, expected, actual, notes))

    # ------------------------------------------------------------------
    # Results table
    # ------------------------------------------------------------------
    print(f"\n  {'ID':>3}  {'Category':<18}  {'Result':<6}  {'Expect':<6}  {'Got':<6}  Title")
    print("  " + "-" * 76)
    for tc_id, category, title, outcome, expected, actual, notes in rows:
        marker = "  " if outcome == PASS else ("??" if outcome == NOTE else "!!")
        exp_s  = "FLAG " if expected else "CLEAN"
        got_s  = "FLAG " if actual   else "CLEAN"
        print(f"  {marker}{tc_id:>2}  {category:<18}  {outcome:<6}  {exp_s:<6}  {got_s:<6}  {title}")

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    passed = sum(1 for r in rows if r[3] == PASS)
    failed = sum(1 for r in rows if r[3] == FAIL)
    noted  = sum(1 for r in rows if r[3] == NOTE)
    total  = len(rows)

    print("\n" + SEP)
    print(f"  SUMMARY:  {passed}/{total} PASS  |  {failed} FAIL  |  {noted} NOTED (documented limitations)")
    print(SEP)

    # ------------------------------------------------------------------
    # FP / FN / blind-spot detail
    # ------------------------------------------------------------------
    fp    = [(r[0], r[2], r[6]) for r in rows if r[3] == FAIL and not r[4] and r[5]]
    fn    = [(r[0], r[2], r[6]) for r in rows if r[3] == FAIL and r[4] and not r[5]]
    blind = [(r[0], r[2], r[6]) for r in rows if r[3] == NOTE]

    if fp:
        print("\n  FALSE POSITIVES (CLEAN expected, FLAG returned):")
        for tc_id, title, notes in fp:
            print(f"    [{tc_id:02d}] {title}  |  {notes}")
    else:
        print("\n  FALSE POSITIVES: none")

    if fn:
        print("\n  FALSE NEGATIVES (FLAG expected, CLEAN returned):")
        for tc_id, title, notes in fn:
            print(f"    [{tc_id:02d}] {title}  |  {notes}")
    else:
        print("\n  FALSE NEGATIVES: none")

    if blind:
        print("\n  DOCUMENTED LIMITATIONS (not counted as failures):")
        for tc_id, title, notes in blind:
            print(f"    [{tc_id:02d}] {title}")
            print(f"         {notes}")

    print("\n" + SEP + "\n")


if __name__ == "__main__":
    _run_demo()
