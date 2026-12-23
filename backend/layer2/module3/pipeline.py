"""
pipeline.py
===========
PRISM | Layer 2 | Module 3: Unified Link, QR & Payment Analysis Orchestrator

Produces three separate heuristic signals (0.0-1.0, or None when not assessed):
- qr_risk_score:      suspicious traits of the QR/payment payload itself
- url_risk_score:     risk of the links found in the text, screenshot or QR
- qr_mismatch_score:  contradiction between the message and what the QR does
No signal is derived from another, so one piece of evidence is counted once.

Anything that could not be checked is listed in `incomplete_reasons`; it is never
converted into a zero score.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from layer2.module3.context_checker import MESSAGE, SCREENSHOT, ContextMatchResult, evaluate_context_match
from layer2.module3.payload_classifier import classify_qr_payload, is_ussd_forwarding
from layer2.module3.qr_decoder import (
    MAX_PAYLOAD_CHARS,
    ImageValidationError,
    decode_qr_array,
    load_validated_image,
    run_ocr,
)
from layer2.module3.schemas import (
    DomainAgeStatus,
    LinkQrAnalysisResponse,
    MessageLanguage,
    QrAnalysisResult,
    QrOccurrence,
    QrPayloadItem,
    StatusNote,
    UrlAnalysisItem,
    UrlSource,
)
from layer2.module3.upi_analyzer import payment_risk_score
from layer2.module3.url_analyzer import (
    TRUSTED_DOMAIN_SET,
    canonical_url_key,
    evaluate_url_static,
    extract_urls_from_text,
    lookup_domain_age_safe,
    normalize_url,
)
from layer2.module3.webpage_inspector import trace_and_inspect_url
from layer2.shared.message_language import MessageInterpreter, MessageView, get_interpreter

log = logging.getLogger(__name__)

MAX_URLS_PER_REQUEST = 5
HIGH_RISK = 0.65
SUSPICIOUS = 0.35

_FETCH_MESSAGES = {
    "timeout": "The website did not respond in time, so its content was not checked.",
    "http_error": "The website returned an error, so its content was not checked.",
    "dns_error": "The website address could not be resolved.",
    "redirect_limit": "The link redirects too many times; its final destination is unknown.",
    "redirect_loop": "The link redirects in a loop; its final destination is unknown.",
    "client_redirect": "The page redirects inside the browser; its final destination was not checked.",
    "captcha_gate": "The page is behind a CAPTCHA, which is never bypassed.",
    "login_wall": "The page requires a login, which is never attempted.",
    "non_html": "The link points to a file rather than a web page; the file was not checked.",
    "blocked_ssrf": "The link was not opened because its destination is not permitted.",
    "error": "The website could not be reached, so its content was not checked.",
}


@dataclass
class _UrlCandidate:
    url: str
    sources: list[UrlSource] = field(default_factory=list)
    qr_payload_indexes: list[int] = field(default_factory=list)


class LinkQrPaymentPipeline:
    """Stateless, CPU-lightweight orchestrator for Module 3."""

    def __init__(
        self,
        *,
        max_hops: int = 5,
        fetch_timeout: float = 5.0,
        max_urls: int = MAX_URLS_PER_REQUEST,
        interpreter: Optional[MessageInterpreter] = None,
    ):
        self.max_hops = max_hops
        self.fetch_timeout = fetch_timeout
        self.max_urls = max_urls
        self._interpreter = interpreter  # None = the instance shared with Module 1

    # ------------------------------------------------------------------
    # One URL
    # ------------------------------------------------------------------

    async def analyze_single_url(
        self,
        raw_url: str,
        *,
        source: UrlSource = "text",
        fetch_webpage: bool = False,
        lookup_domain_age: bool = True,
        resolver: Optional[Callable[[str, int], list[str]]] = None,
        fetcher: Optional[Callable[[str], Any]] = None,
    ) -> UrlAnalysisItem:
        norm_url = normalize_url(raw_url)
        first = evaluate_url_static(norm_url)
        if first.status != "analyzed":
            return UrlAnalysisItem(
                original_url=raw_url, final_url=norm_url, source=source, sources=[source],
                analysis_status=first.status,  # type: ignore[arg-type]
                incomplete_reason=first.reasons[0],
                domain_age_status="no_domain",
            )

        score = first.score
        reasons = list(first.reasons)
        final_url, last = norm_url, first
        redirect_path, fetch_status, evidence, incomplete = [], "skipped", None, None

        # A script: link has no host to visit
        if fetch_webpage and first.hostname:
            page = await trace_and_inspect_url(
                norm_url, max_hops=self.max_hops, timeout=self.fetch_timeout, resolver=resolver, fetcher=fetcher
            )
            final_url, redirect_path = page.final_url, page.redirect_path
            fetch_status, evidence = page.fetch_status, page.prompt_evidence
            incomplete = _FETCH_MESSAGES.get(fetch_status)
            if page.blocked_internal:
                score = max(score, 0.85)
                reasons.append("The link leads to a private or internal network address.")

        # Score every destination in the chain, not only the first and last
        destinations = list(dict.fromkeys([hop.url for hop in redirect_path] + [final_url]))
        for url in destinations:
            if url == norm_url:
                continue
            hop_eval = evaluate_url_static(url)
            label = "Final destination" if url == final_url else "Intermediate redirect"
            if hop_eval.status != "analyzed":
                incomplete = incomplete or f"{label} could not be analysed."
                continue
            score = max(score, hop_eval.score)
            reasons.extend(f"{label}: {r}" for r in hop_eval.reasons if r not in reasons)
            if url == final_url:
                last = hop_eval
        if last.effective_domain != first.effective_domain:
            reasons.append(f"Cross-domain redirect: '{first.effective_domain}' -> '{last.effective_domain}'.")

        redirect_count = max(0, len(redirect_path) - 1)
        if redirect_count >= 3:
            score = min(1.0, score + 0.10)
            reasons.append(f"Long redirect chain ({redirect_count} hops) detected.")

        if last.is_shortener:
            incomplete = incomplete or "The shortened link was not expanded, so its real destination is unknown."

        trusted = last.effective_domain in TRUSTED_DOMAIN_SET and not last.is_homoglyph and not last.is_punycode
        if evidence is not None:
            score = max(score, self._page_risk(evidence, first, last, trusted))
            if not trusted:
                reasons.extend(i for i in evidence.matched_indicators if i not in reasons)
            elif self._sends_data_offsite(evidence):
                reasons.append("A form on this trusted website submits to an unrelated, untrusted website.")

        age_domain = last.effective_domain
        age_days: Optional[int] = None
        age_status: DomainAgeStatus = "unknown" if age_domain else "no_domain"
        if lookup_domain_age and age_domain:
            age_days, age_status = await asyncio.to_thread(lookup_domain_age_safe, age_domain)  # type: ignore[assignment]
            if age_days is not None and not trusted:
                if age_days < 30:
                    score = min(1.0, max(score, 0.60) + 0.15)
                    reasons.append(f"Newly registered domain ({age_days} days old).")
                elif age_days < 90:
                    score = min(1.0, score + 0.08)
                    reasons.append(f"Recently registered domain ({age_days} days old).")

        return UrlAnalysisItem(
            original_url=raw_url,
            final_url=final_url,
            effective_domain=first.effective_domain,
            final_domain=last.effective_domain,
            source=source,
            sources=[source],
            analysis_status="partial" if incomplete else "analyzed",
            incomplete_reason=incomplete,
            url_risk_score=round(min(1.0, score), 4),
            is_typosquat=first.is_typosquat or last.is_typosquat,
            is_homoglyph=first.is_homoglyph or last.is_homoglyph,
            is_punycode=first.is_punycode or last.is_punycode,
            is_shortener=first.is_shortener,
            is_raw_ip=first.is_raw_ip or last.is_raw_ip,
            is_hosted_phishing_platform=first.is_hosted_phishing_platform or last.is_hosted_phishing_platform,
            target_spoofed=last.target_spoofed or first.target_spoofed,
            similarity_score=max(first.similarity_score, last.similarity_score),
            domain_age_days=age_days,
            domain_age_status=age_status,
            redirect_path=redirect_path,
            redirect_count=redirect_count,
            fetch_status=fetch_status,  # type: ignore[arg-type]
            prompt_evidence=evidence,
            risk_reasons=reasons,
        )

    @staticmethod
    def _sends_data_offsite(evidence) -> bool:
        return any(
            evaluate_url_static(action).effective_domain not in TRUSTED_DOMAIN_SET
            for action in evidence.external_form_actions
        )

    @classmethod
    def _page_risk(cls, evidence, first, last, trusted: bool) -> float:
        """Risk from what the page asks for. Login forms are normal on a trusted site."""
        if trusted:
            return 0.85 if cls._sends_data_offsite(evidence) else 0.0
        risk = 0.0
        if evidence.has_password_field or evidence.has_kyc_id_prompt:
            risk = 0.65
        if evidence.has_upi_payment_prompt:
            risk = max(risk, 0.72)
        if evidence.has_otp_pin_prompt or evidence.has_card_prompt or evidence.external_form_actions:
            risk = max(risk, 0.85)
        if evidence.has_password_field and (
            last.is_typosquat or last.is_homoglyph or last.is_hosted_phishing_platform
            or first.is_shortener or evidence.external_form_actions
        ):
            risk = 0.90
        return risk

    # ------------------------------------------------------------------
    # Whole request
    # ------------------------------------------------------------------

    async def analyze(
        self,
        *,
        image_bytes: Optional[bytes] = None,
        text: Optional[str] = None,
        explicit_urls: Optional[list[str]] = None,
        run_ocr_on_image: bool = True,
        fetch_webpages: bool = False,
        lookup_domain_age: bool = True,
        resolver: Optional[Callable[[str, int], list[str]]] = None,
        fetcher: Optional[Callable[[str], Any]] = None,
        image_error: Optional[ImageValidationError] = None,
    ) -> LinkQrAnalysisResponse:
        """`image_error` lets a caller report an upload it already rejected (e.g. too large)."""
        notes: list[StatusNote] = []
        candidates: dict[str, _UrlCandidate] = {}

        def note(code: str, message: str) -> None:
            if not any(n.code == code and n.message == message for n in notes):
                notes.append(StatusNote(code=code, message=message))

        def add_url(url: str, source: UrlSource, payload_index: Optional[int] = None) -> None:
            if not url or not url.strip():
                return
            item = candidates.setdefault(canonical_url_key(url), _UrlCandidate(url.strip()))
            if source not in item.sources:
                item.sources.append(source)
            if payload_index is not None and payload_index not in item.qr_payload_indexes:
                item.qr_payload_indexes.append(payload_index)

        qr = QrAnalysisResult()
        if image_error is not None or image_bytes is not None:
            qr = await self._read_image(image_bytes, image_error, run_ocr_on_image, note)

        # QR links first: they take priority if the URL limit is reached
        for item in qr.payloads:
            for url in item.extracted_urls:
                add_url(url, "qr", item.payload_index)
        for url in explicit_urls or []:
            add_url(url, "explicit")
        for url in extract_urls_from_text(text or ""):
            add_url(url, "text")
        for url in extract_urls_from_text(qr.ocr_text):
            add_url(url, "ocr")

        selected = list(candidates.values())[: self.max_urls]
        skipped = len(candidates) - len(selected)
        if skipped:
            note("urls_not_analyzed", f"{skipped} additional link(s) were not checked (limit {self.max_urls} per scan).")

        urls = list(
            await asyncio.gather(
                *(self._analyze_candidate(c, fetch_webpages, lookup_domain_age, resolver, fetcher) for c in selected)
            )
        )
        for u in urls:
            if u.incomplete_reason:
                note(f"url_{u.analysis_status}", f"{u.final_domain or u.original_url[:80]}: {u.incomplete_reason}")

        views = await self._read_messages(qr, text or "", note)
        self._match_context(qr, urls, views)
        return self._assemble(qr, urls, notes, len(candidates), fetch_webpages)

    async def _read_image(self, image_bytes, image_error, with_ocr: bool, note) -> QrAnalysisResult:
        qr = QrAnalysisResult()
        try:
            if image_error is not None:
                raise image_error
            image, scale = await asyncio.to_thread(load_validated_image, image_bytes)
        except ImageValidationError as exc:
            qr.decode_status = "invalid_image"
            qr.errors.append(str(exc))
            note(exc.code, f"{exc} The image was not analysed.")
            return qr

        try:
            outcome = await asyncio.to_thread(decode_qr_array, image, scale)
        except Exception:
            log.exception("QR decoding failed")
            qr.decode_status = "error"
            qr.errors.append("QR decoding failed.")
            note("qr_decode_error", "QR decoding failed unexpectedly.")
        else:
            qr.decode_status = outcome.status  # type: ignore[assignment]
            qr.undecoded_qr_count = outcome.undecoded_count
            qr.qr_count = len(outcome.occurrences)
            qr.qr_detected = qr.qr_count > 0
            if outcome.status == "unreadable_qr":
                note("qr_unreadable", "A QR code is visible but could not be read. Try a sharper, closer image.")
            elif outcome.status == "partial":
                note("qr_partially_decoded", "Not every QR code in the image could be read.")

            unique: dict[str, QrPayloadItem] = {}
            for idx, occurrence in enumerate(outcome.occurrences):
                item = unique.get(occurrence.raw_payload)
                if item is None:
                    item = unique[occurrence.raw_payload] = self._analyze_payload(occurrence, len(unique), note)
                item.occurrences.append(QrOccurrence(qr_index=idx, bounding_box=occurrence.bounding_box))
            qr.payloads = list(unique.values())
            qr.unique_payload_count = len(unique)

        if with_ocr:
            try:
                qr.ocr_text, qr.ocr_status = await asyncio.to_thread(run_ocr, image)  # type: ignore[assignment]
            except Exception:
                log.exception("Screenshot OCR failed")
                qr.ocr_status = "unavailable"
                qr.errors.append("Screenshot OCR failed.")
            if qr.decode_status == "no_qr" and qr.ocr_status == "unavailable":
                note("image_not_read", "No QR code was found and the image text could not be read, so the image was not assessed.")
        return qr

    @staticmethod
    def _analyze_payload(occurrence, index: int, note) -> QrPayloadItem:
        raw = occurrence.raw_payload
        item = QrPayloadItem(
            payload_index=index,
            raw_payload=raw[:MAX_PAYLOAD_CHARS],
            decoder_engine=occurrence.decoder_engine,
            preprocess_stage=occurrence.preprocess_stage,
        )
        if len(raw) > MAX_PAYLOAD_CHARS:
            item.analysis_status = "payload_too_long"
            note("payload_too_long", "A QR payload exceeds the length limit and was not analysed.")
            return item

        item.payload_type, item.payment_intent, item.extracted_urls = classify_qr_payload(raw)
        payment = item.payment_intent
        if payment is not None:
            item.qr_risk_score = payment_risk_score(payment)
            item.qr_risk_reasons = [i.message for i in payment.risk_indicators]
            structure = payment.validation.structure_status
            if structure == "invalid":
                note("payment_invalid", "The payment QR contains invalid or conflicting details and could not be verified.")
            elif structure == "unsupported":
                item.analysis_status = "unsupported"
                note("payment_unsupported", "This type of payment QR is not supported.")
        elif is_ussd_forwarding(raw):
            item.qr_risk_score = 0.95
            item.qr_risk_reasons = [
                "This QR dials a call-forwarding code (such as *21* or *401*), commonly used to divert bank OTP calls."
            ]
        elif not item.extracted_urls:
            # Phone number, SMS, Wi-Fi or plain text: readable, but PRISM has no checks for it
            item.analysis_status = "unsupported"
            note("unsupported_payload", f"The QR contains {item.payload_type.replace('_', ' ')} data, which is not risk-assessed.")
        return item

    async def _analyze_candidate(self, candidate, fetch, lookup, resolver, fetcher) -> UrlAnalysisItem:
        try:
            item = await self.analyze_single_url(
                candidate.url, source=candidate.sources[0], fetch_webpage=fetch,
                lookup_domain_age=lookup, resolver=resolver, fetcher=fetcher,
            )
        except Exception:  # one bad link must not discard the other findings
            log.exception("URL analysis failed")
            item = UrlAnalysisItem(
                original_url=candidate.url, final_url=candidate.url, source=candidate.sources[0],
                analysis_status="error", incomplete_reason="This link could not be analysed.",
            )
        item.sources = candidate.sources
        item.qr_payload_indexes = candidate.qr_payload_indexes
        return item

    async def _read_messages(self, qr: QrAnalysisResult, text: str, note) -> dict[str, MessageView]:
        """English view of the user's text and of the screenshot text, kept apart. Only for comparison."""
        if not any(
            p.payment_intent or p.payload_type == "url" or is_ussd_forwarding(p.raw_payload) for p in qr.payloads
        ):
            return {}
        sources = {MESSAGE: text, SCREENSHOT: qr.ocr_text}
        sources = {origin: value for origin, value in sources.items() if value.strip()}
        interpreter = self._interpreter or get_interpreter()
        views = dict(zip(sources, await asyncio.gather(*(interpreter.interpret(v) for v in sources.values()))))
        qr.message_languages = [
            MessageLanguage(source="user_text" if origin == MESSAGE else "ocr", **view.language.summary())
            for origin, view in views.items()
        ]
        if MESSAGE in views and not views[MESSAGE].language.resolved:
            note("message_not_assessed", "The message could not be compared with the QR because its language was not resolved.")
        return views

    @staticmethod
    def _match_context(qr: QrAnalysisResult, urls: list[UrlAnalysisItem], views: dict[str, MessageView]) -> None:
        texts = {origin: view.comparison_text or "" for origin, view in views.items()}
        translated = {origin for origin, view in views.items() if view.language.translated}
        unresolved = {origin for origin, view in views.items() if not view.language.resolved}
        for item in qr.payloads:
            if item.analysis_status == "payload_too_long":
                result = ContextMatchResult(None, "not_applicable")
            else:
                destinations = [
                    # None = destination not established
                    u.final_domain if u.url_risk_score is not None and not (
                        u.fetch_status in ("redirect_limit", "redirect_loop", "client_redirect")
                        or evaluate_url_static(u.final_url).is_shortener
                    ) else None
                    for u in urls if item.payload_index in u.qr_payload_indexes
                ]
                result = evaluate_context_match(
                    item.raw_payload, item.payload_type, item.payment_intent,
                    context_text=texts.get(MESSAGE, ""), ocr_text=texts.get(SCREENSHOT, ""),
                    destinations=destinations, translated=translated, unresolved=unresolved,
                )
            item.claim_mismatch_score = result.score
            item.claim_mismatch_status = result.status  # type: ignore[assignment]
            item.claim_mismatch_reasons = result.reasons

        qr.qr_risk_score = _max_known(p.qr_risk_score for p in qr.payloads)
        qr.qr_mismatch_score = _max_known(p.claim_mismatch_score for p in qr.payloads)
        statuses = {p.claim_mismatch_status for p in qr.payloads}
        for status in ("contradiction", "not_assessed", "ambiguous", "insufficient_context", "consistent"):
            if status in statuses:
                qr.mismatch_status = status  # type: ignore[assignment]
                break
        qr.risk_evidence = list(dict.fromkeys(r for p in qr.payloads for r in p.qr_risk_reasons))
        qr.mismatch_evidence = list(dict.fromkeys(r for p in qr.payloads for r in p.claim_mismatch_reasons))

    # ------------------------------------------------------------------
    # Aggregation
    # ------------------------------------------------------------------

    @staticmethod
    def _assemble(
        qr: QrAnalysisResult, urls: list[UrlAnalysisItem], notes: list[StatusNote],
        discovered: int, fetch_requested: bool,
    ) -> LinkQrAnalysisResponse:
        url_risk = _max_known(u.url_risk_score for u in urls)
        known = [s for s in (qr.qr_risk_score, url_risk, qr.qr_mismatch_score) if s is not None]
        strongest = max(known, default=0.0)

        # Verdict: findings come first, then incompleteness; "no risk indicators"
        # requires that something was assessed and nothing was left unchecked.
        if strongest >= HIGH_RISK:
            verdict = "high_risk"
        elif strongest >= SUSPICIOUS:
            verdict = "suspicious"
        elif notes:
            verdict = "unable_to_verify"
        elif known:
            verdict = "no_risk_indicators"
        else:
            verdict = "not_applicable"  # no QR and no link in the input

        if not notes:
            status, verification = "success", "complete" if known else "not_applicable"
        elif known:
            status, verification = "partial", "partial"
        else:
            status, verification = "inconclusive", "unable_to_verify"

        limitations = []
        if any(p.payment_intent for p in qr.payloads):
            limitations.append(
                "Payee identity is not verified: a UPI ID, payee name or merchant code does not prove who owns the account."
            )
        if any(p.claim_mismatch_status in ("insufficient_context", "ambiguous") for p in qr.payloads):
            limitations.append("The QR could not be compared with a clear claim; add the message that came with it.")
        if any(p.claim_mismatch_status == "not_assessed" for p in qr.payloads) and not any(
            n.code == "message_not_assessed" for n in notes
        ):
            limitations.append("The text in the image was not compared with the QR because its language could not be resolved.")
        if qr.decode_status == "no_qr":
            limitations.append("No QR code was found in the image. Other image content is not assessed by this module.")
        if qr.ocr_status == "unavailable":
            limitations.append("Text in the image was not read because OCR is unavailable.")
        if urls and all(u.fetch_status == "skipped" for u in urls):
            limitations.append("Links were assessed from their address only; the websites were not opened.")
        if any(u.domain_age_status == "unknown" for u in urls):
            limitations.append("The age of at least one website could not be determined.")

        ages = sorted(
            ((u.domain_age_days, u.final_domain or u.effective_domain) for u in urls if u.domain_age_days is not None),
            key=lambda pair: pair[0],
        )
        if ages:
            (age, domain), age_status = ages[0], "known"
        else:
            age = None
            domain = next((u.final_domain or u.effective_domain for u in urls if u.final_domain or u.effective_domain), None)
            age_status = "unknown" if domain else "no_domain"

        evidence = qr.mismatch_evidence + qr.risk_evidence
        evidence += [
            f.message for p in qr.payloads if p.payment_intent
            for f in p.payment_intent.validation.findings if f.severity == "error"
        ]
        evidence += [f"[{u.final_domain or u.original_url[:80]}] {r}" for u in urls for r in u.risk_reasons]

        return LinkQrAnalysisResponse(
            status=status,  # type: ignore[arg-type]
            verification_status=verification,  # type: ignore[arg-type]
            verdict=verdict,  # type: ignore[arg-type]
            incomplete_reasons=notes,
            limitations=limitations,
            safe_actions=_safe_actions(qr, verdict, url_risk),
            qr_risk_score=qr.qr_risk_score,
            url_risk_score=url_risk,
            qr_mismatch_score=qr.qr_mismatch_score,
            domain_age_days=age,
            domain_age_status=age_status,  # type: ignore[arg-type]
            primary_domain=domain,
            qr_analysis=qr,
            url_analyses=urls,
            evidence=list(dict.fromkeys(evidence)),
            metadata={
                "total_urls_discovered": discovered,
                "urls_analyzed": len(urls),
                "urls_truncated": max(0, discovered - len(urls)),
                "live_fetch_requested": fetch_requested,
            },
        )


def _max_known(scores) -> Optional[float]:
    known = [s for s in scores if s is not None]
    return round(max(known), 4) if known else None


def _safe_actions(qr: QrAnalysisResult, verdict: str, url_risk: Optional[float]) -> list[str]:
    """Deterministic advice based only on findings; available without any LLM."""
    actions: list[str] = []
    payments = [p.payment_intent for p in qr.payloads if p.payment_intent]
    risky = verdict in ("high_risk", "suspicious")

    if any(is_ussd_forwarding(p.raw_payload) for p in qr.payloads):
        actions.append("Do not dial this code. If you already did, dial ##002# to cancel call forwarding and contact your bank.")
    if payments:
        if (qr.qr_mismatch_score or 0) >= SUSPICIOUS or (qr.qr_risk_score or 0) >= SUSPICIOUS:
            actions.append("Do not approve this payment request or enter your UPI PIN.")
        if any(i.validation.structure_status == "invalid" for i in payments):
            actions.append("Do not use this payment QR: its details are invalid. Ask the payee for a new one.")
        actions.append("Entering your UPI PIN authorises money to leave your account; it is never needed to receive money.")
        actions.append("Before paying, check the payee name shown in your UPI app and confirm it with the payee another way.")
        if any(i.intent_action == "mandate" for i in payments):
            actions.append("Review mandates in your UPI app and cancel any you do not recognise.")
    if url_risk is not None:
        if url_risk >= SUSPICIOUS:
            actions.append("Do not open this link or enter passwords, OTPs, card or KYC details on it.")
        else:
            actions.append("Type the organisation's official web address yourself instead of following a link.")
    if qr.decode_status in ("invalid_image", "unreadable_qr", "partial", "error"):
        actions.append("Upload a clear PNG, JPEG or WEBP image (up to 5 MB) and do not scan the QR until it has been checked.")
    if verdict == "unable_to_verify":
        actions.append("Treat this as unverified: this result does not mean it is safe.")
    if risky:
        actions.append("If you have already paid or shared details, call 1930 or report it at cybercrime.gov.in, and contact your bank.")
    return actions
