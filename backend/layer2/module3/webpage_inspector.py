"""
webpage_inspector.py
====================
PRISM | Layer 2 | Module 3: SSRF-Safe Bounded Redirect Tracer & Webpage Inspector
Platform Safeguards strictly enforced:
- Disabled unless the operator sets PRISM_ENABLE_LIVE_FETCH=1 AND the caller opts in
- SSRF validation (via ssrf_guard.validate_url_safe) BEFORE every single hop, and the
  TCP connection is pinned to the exact addresses that were validated
- Bounded redirect chain (default max_hops=5) with loop detection
- Connect/read timeouts, one overall deadline, and a maximum response byte cap (256 KB)
- Read-only GET requests: NEVER submits forms, NEVER logs in, NEVER bypasses CAPTCHAs
- Inspects public HTML for credential, OTP/PIN, card, UPI, and KYC prompt evidence
"""

from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse

from layer2.module3.schemas import (
    CredentialPaymentPromptEvidence,
    FetchStatus,
    RedirectHop,
)
from layer2.module3.ssrf_guard import is_ip_blocked, live_fetch_enabled, validate_url_safe

log = logging.getLogger(__name__)

try:
    import httpcore  # type: ignore
    _HAS_HTTPCORE = True
except Exception:
    httpcore = None
    _HAS_HTTPCORE = False

try:
    from bs4 import BeautifulSoup  # type: ignore
    _HAS_BS4 = True
except Exception:
    BeautifulSoup = None
    _HAS_BS4 = False


DEFAULT_MAX_HOPS = 5
DEFAULT_TIMEOUT_SECONDS = 5.0
DEFAULT_TOTAL_TIMEOUT_SECONDS = 12.0
DEFAULT_MAX_BYTES = 256 * 1024  # 256 KB
USER_AGENT = "TrustForge-SafetyInspector/1.0 (+no-form-submit; read-only)"

# Meta-refresh or an immediate script navigation: the real destination was not seen
_CLIENT_REDIRECT_RE = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*url\s*="""
    r"""|<script[^>]*>\s*(?:window\.|document\.|top\.)?location(?:\.href)?\s*=""",
    re.I,
)

_CAPTCHA_PATTERNS = (
    "g-recaptcha",
    "recaptcha/api.js",
    "h-captcha",
    "hcaptcha.com",
    "cf-turnstile",
    "challenges.cloudflare.com",
    "verify you are human",
    "checking your browser before accessing",
)

_OTP_PIN_RE = re.compile(
    r"\b(?:otp|one[\s-]*time[\s-]*password|upi[\s-]*pin|m[\s-]*pin|t[\s-]*pin|atm[\s-]*pin|enter\s+pin)\b",
    re.I,
)
_CARD_RE = re.compile(
    r"\b(?:cvv|cvc|card\s*number|debit\s*card|credit\s*card|expiry\s*date|exp\s*date|valid\s*thru)\b",
    re.I,
)
_UPI_PAY_RE = re.compile(
    r"(?:upi://pay|phonepe://|paytmmp://|tez://upi|\benter\s+upi\s+id\b|\bvirtual\s+payment\s+address\b|\bpay\s+via\s+upi\b)",
    re.I,
)
_KYC_ID_RE = re.compile(
    r"\b(?:aadhaar|aadhar|pan\s*card|pan\s*number|kyc\s*verification|bank\s*account\s*number|ifsc\s*code|net\s*banking)\b",
    re.I,
)
_LOGIN_RE = re.compile(
    r"\b(?:sign\s*in|log\s*in|customer\s*id|user\s*id|password|passcode)\b",
    re.I,
)


@dataclass
class PageInspectionResult:
    final_url: str
    redirect_path: list[RedirectHop]
    fetch_status: FetchStatus
    prompt_evidence: Optional[CredentialPaymentPromptEvidence] = None
    error: Optional[str] = None
    blocked_internal: bool = False  # the link pointed at a private/internal address


def inspect_html_content(
    html: str,
    page_url: str,
) -> CredentialPaymentPromptEvidence:
    """
    Parse public HTML content (read-only) to extract evidence of credential,
    OTP/PIN, card, UPI payment, or KYC prompts, as well as CAPTCHA/login gates.
    Uses BeautifulSoup when available with a safe regex fallback.
    """
    evidence = CredentialPaymentPromptEvidence()
    if not html:
        return evidence

    html_lower = html.lower()
    page_host = (urlparse(page_url).hostname or "").lower()

    # 1. Detect CAPTCHA / anti-bot gates (we STOP and report; never bypass)
    for marker in _CAPTCHA_PATTERNS:
        if marker in html_lower:
            evidence.has_captcha_gate = True
            evidence.matched_indicators.append(f"CAPTCHA / bot gate detected ({marker}); not bypassed.")
            break

    text_blob = ""
    if _HAS_BS4 and BeautifulSoup is not None:
        soup = BeautifulSoup(html, "html.parser")
        if soup.title and soup.title.string:
            evidence.page_title = " ".join(soup.title.string.split())[:140]

        forms = soup.find_all("form")
        inputs = soup.find_all("input")
        anchors = soup.find_all("a", href=True)

        if forms:
            for form in forms:
                action = (form.get("action") or "").strip()
                if action and not action.startswith("#"):
                    abs_action = urljoin(page_url, action)
                    action_host = (urlparse(abs_action).hostname or "").lower()
                    if action_host and page_host and action_host != page_host:
                        if abs_action not in evidence.external_form_actions:
                            evidence.external_form_actions.append(abs_action)

        for inp in inputs:
            itype = (inp.get("type") or "text").lower()
            attrs = " ".join(
                str(inp.get(k) or "") for k in ("name", "id", "placeholder", "aria-label", "autocomplete")
            )
            if itype == "password":
                evidence.has_password_field = True
                evidence.has_login_form = True
            if _OTP_PIN_RE.search(attrs):
                evidence.has_otp_pin_prompt = True
            if _CARD_RE.search(attrs):
                evidence.has_card_prompt = True
            if _KYC_ID_RE.search(attrs):
                evidence.has_kyc_id_prompt = True
            if _UPI_PAY_RE.search(attrs):
                evidence.has_upi_payment_prompt = True

        for a in anchors:
            href = (a.get("href") or "").lower()
            if href.startswith(("upi://", "phonepe://", "paytmmp://", "tez://", "bhim://")):
                evidence.has_upi_payment_prompt = True

        # Strip script/style before text inspection
        for tag in soup(["script", "style", "noscript"]):
            tag.decompose()
        text_blob = " ".join(soup.get_text(separator=" ").split())[:20000]
    else:
        # Lightweight regex fallback when BeautifulSoup is not installed
        title_m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
        if title_m:
            evidence.page_title = " ".join(title_m.group(1).split())[:140]
        if re.search(r"""<input[^>]+type=["']?password["']?""", html, re.I):
            evidence.has_password_field = True
            evidence.has_login_form = True
        for m in re.finditer(r"""<form[^>]+action=["']([^"']+)["']""", html, re.I):
            abs_action = urljoin(page_url, m.group(1).strip())
            action_host = (urlparse(abs_action).hostname or "").lower()
            if action_host and page_host and action_host != page_host:
                if abs_action not in evidence.external_form_actions:
                    evidence.external_form_actions.append(abs_action)
        for m in re.finditer(r"""<input[^>]+>""", html, re.I):
            tag_str = m.group(0)
            if _OTP_PIN_RE.search(tag_str):
                evidence.has_otp_pin_prompt = True
            if _CARD_RE.search(tag_str):
                evidence.has_card_prompt = True
            if _KYC_ID_RE.search(tag_str):
                evidence.has_kyc_id_prompt = True
            if _UPI_PAY_RE.search(tag_str):
                evidence.has_upi_payment_prompt = True
        text_blob = re.sub(r"<[^>]+>", " ", html)[:20000]

    # Text-level prompt signal checks (only strong when paired with form/input or explicit prompt)
    has_any_form = bool(re.search(r"<(?:form|input)\b", html, re.I))
    if has_any_form and _LOGIN_RE.search(text_blob):
        evidence.has_login_form = True
    if _OTP_PIN_RE.search(text_blob) and has_any_form:
        evidence.has_otp_pin_prompt = True
    if _CARD_RE.search(text_blob) and has_any_form:
        evidence.has_card_prompt = True
    if _UPI_PAY_RE.search(html):
        evidence.has_upi_payment_prompt = True
    if _KYC_ID_RE.search(text_blob) and has_any_form:
        evidence.has_kyc_id_prompt = True

    # Build human-readable indicator list
    if evidence.has_password_field:
        evidence.matched_indicators.append("Password input field detected on destination page.")
    if evidence.has_otp_pin_prompt:
        evidence.matched_indicators.append("OTP / UPI PIN / MPIN prompt detected.")
    if evidence.has_card_prompt:
        evidence.matched_indicators.append("Card number / CVV / expiry prompt detected.")
    if evidence.has_upi_payment_prompt:
        evidence.matched_indicators.append("UPI payment / VPA deep-link prompt detected on page.")
    if evidence.has_kyc_id_prompt:
        evidence.matched_indicators.append("Sensitive KYC / PAN / Aadhaar / NetBanking form detected.")
    if evidence.external_form_actions:
        evidence.matched_indicators.append(
            f"Form submits credentials to external host: {evidence.external_form_actions[0]}"
        )

    return evidence


class _PinnedBackend(httpcore.AsyncNetworkBackend if _HAS_HTTPCORE else object):
    """
    Opens TCP connections only to the IP addresses the SSRF guard approved.

    The hostname is never resolved again at connect time, so a DNS answer that
    changes after validation (DNS rebinding) cannot redirect the connection. TLS still
    verifies the certificate against the hostname, because only the TCP dial is changed.
    """

    def __init__(self, approved_ips: tuple[str, ...], inner: Any = None):
        self._approved_ips = approved_ips
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        last_error: Exception = httpcore.ConnectError("No approved address")
        for ip in self._approved_ips:
            if is_ip_blocked(ip)[0]:
                raise httpcore.ConnectError("Destination address is not permitted")
            try:
                return await self._inner.connect_tcp(
                    ip, port, timeout=timeout, local_address=local_address, socket_options=socket_options
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_error = exc
        raise last_error

    async def connect_unix_socket(self, path, timeout=None, socket_options=None):
        raise httpcore.ConnectError("Unix sockets are not permitted")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


async def _pinned_get(
    url: str, approved_ips: tuple[str, ...], timeout: float, max_bytes: int, inner_backend: Any = None
) -> tuple[int, dict[str, str], bytes]:
    """
    One read-only GET to a pre-approved address. httpcore neither follows redirects,
    keeps cookies, nor reads proxy settings from the environment, and it does not
    decompress, so `max_bytes` is a true bound on what is held in memory.
    """
    headers = {
        "Host": urlparse(url).netloc,
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5",
        "Accept-Encoding": "identity",
    }
    timeouts = {"connect": min(3.0, timeout), "read": timeout, "write": timeout, "pool": timeout}
    async with httpcore.AsyncConnectionPool(
        network_backend=_PinnedBackend(approved_ips, inner_backend), retries=0, max_connections=1
    ) as pool:
        async with pool.stream("GET", url, headers=headers, extensions={"timeout": timeouts}) as resp:
            body = bytearray()
            async for chunk in resp.aiter_stream():
                body.extend(chunk[: max_bytes - len(body)])
                if len(body) >= max_bytes:
                    break
            response_headers = {
                k.decode("latin-1").lower(): v.decode("latin-1") for k, v in resp.headers
            }
            return resp.status, response_headers, bytes(body)


async def trace_and_inspect_url(
    url: str,
    *,
    max_hops: int = DEFAULT_MAX_HOPS,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = DEFAULT_MAX_BYTES,
    total_timeout: float = DEFAULT_TOTAL_TIMEOUT_SECONDS,
    resolver: Optional[Callable[[str, int], list[str]]] = None,
    fetcher: Optional[Callable[[str], Any]] = None,
) -> PageInspectionResult:
    """
    Trace up to `max_hops` redirects safely (re-running SSRF checks at every hop)
    and inspect the final public HTML response without submitting forms, running
    scripts or bypassing logins/CAPTCHAs.

    Only `fetch_status == "fetched"` means the destination page was actually inspected.
    `total_timeout` bounds the entire chain, including DNS.

    `fetcher` is an optional async callable `(url) -> (status_code, headers_dict, body_bytes)`
    for deterministic offline testing. Without it, live fetching must be enabled by the
    operator (PRISM_ENABLE_LIVE_FETCH=1).
    """
    if fetcher is None:
        if not live_fetch_enabled():
            return PageInspectionResult(url, [], "skipped", error="Live webpage inspection is disabled on this server.")
        if not _HAS_HTTPCORE:
            return PageInspectionResult(url, [], "skipped", error="httpcore not installed; live inspection skipped.")

    path: list[RedirectHop] = []  # kept outside so a deadline still reports the hops seen
    try:
        return await asyncio.wait_for(
            _trace(url, path, max_hops, timeout, max_bytes, resolver, fetcher), total_timeout
        )
    except asyncio.TimeoutError:
        return PageInspectionResult(
            path[-1].url if path else url, path, "timeout", error="Inspection exceeded its overall time limit."
        )


async def _trace(
    url: str,
    path: list[RedirectHop],
    max_hops: int,
    timeout: float,
    max_bytes: int,
    resolver: Optional[Callable[[str, int], list[str]]],
    fetcher: Optional[Callable[[str], Any]],
) -> PageInspectionResult:
    visited: set[str] = set()
    current = url

    def stop(status: FetchStatus, error: Optional[str] = None, evidence=None) -> PageInspectionResult:
        return PageInspectionResult(current, path, status, prompt_evidence=evidence, error=error)

    for hop_idx in range(max_hops + 1):
        hop = RedirectHop(hop_index=hop_idx, url=current)
        path.append(hop)

        if current in visited:
            hop.blocked_reason = "Redirect loop detected"
            return stop("redirect_loop", "Redirect loop detected.")
        visited.add(current)

        guard = await asyncio.to_thread(validate_url_safe, current, resolver=resolver)
        hop.resolved_ip = guard.resolved_ips[0] if guard.resolved_ips else None
        if not guard.is_safe:
            hop.blocked_reason = guard.reason
            result = stop("dns_error" if guard.category == "dns" else "blocked_ssrf", guard.reason)
            result.blocked_internal = guard.category == "internal"
            return result

        try:
            if fetcher is not None:
                status_code, headers, body = await fetcher(current)
            else:
                status_code, headers, body = await _pinned_get(current, guard.resolved_ips, timeout, max_bytes)
        except Exception as exc:
            timed_out = "timeout" in exc.__class__.__name__.lower() or "timed out" in str(exc).lower()
            hop.blocked_reason = "Timed out" if timed_out else f"Connection failed ({exc.__class__.__name__})"
            return stop("timeout" if timed_out else "error", hop.blocked_reason)

        headers = {k.lower(): v for k, v in (headers or {}).items()}
        hop.status_code, hop.location = status_code, headers.get("location")

        if status_code in (301, 302, 303, 307, 308) and hop.location:
            if hop_idx >= max_hops:
                return stop("redirect_limit", f"More than {max_hops} redirects; the final destination is unknown.")
            try:
                current = urljoin(current, hop.location.strip())
            except ValueError:
                return stop("error", "Redirect target is malformed.")
            continue

        html = body[:max_bytes].decode("utf-8", errors="replace")
        if status_code in (401, 403):  # access wall; no login is attempted
            evidence = inspect_html_content(html, current)
            evidence.has_login_wall = True
            return stop("captcha_gate" if evidence.has_captcha_gate else "login_wall", evidence=evidence)
        if not 200 <= status_code < 300:
            return stop("http_error", f"The website returned HTTP {status_code}.")
        if headers.get("content-encoding", "identity").lower() not in ("", "identity"):
            return stop("error", "The page is compressed and was not inspected.")

        content_type = headers.get("content-type", "").lower()
        if content_type and "html" not in content_type and "xml" not in content_type:
            return stop("non_html")

        evidence = inspect_html_content(html, current)
        if evidence.has_captcha_gate:
            return stop("captcha_gate", evidence=evidence)
        if _CLIENT_REDIRECT_RE.search(html):
            return stop("client_redirect", "The page redirects from within the browser; this is not followed.", evidence)
        return stop("fetched", evidence=evidence)

    return stop("redirect_limit", "Redirect limit reached.")
