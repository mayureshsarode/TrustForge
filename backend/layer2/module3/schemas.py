"""
schemas.py
==========
PRISM | Layer 2 | Module 3: Link, QR & Payment Analysis
Pydantic request and response contracts aligned with the Layer 3 Fusion Engine.
"""

from __future__ import annotations

from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


PayloadType = Literal[
    "url",
    "payment_intent",
    "phone",
    "sms",
    "wifi",
    "plain_text",
]

UrlSource = Literal["text", "qr", "ocr", "webpage", "explicit"]

FetchStatus = Literal[
    "fetched",
    "blocked_ssrf",
    "skipped",
    "timeout",
    "captcha_gate",
    "login_wall",
    "non_html",
    "http_error",
    "dns_error",
    "redirect_limit",
    "redirect_loop",
    "client_redirect",
    "error",
]

# Outcome of reading the uploaded image. Only "decoded" means every QR was read.
DecodeStatus = Literal[
    "not_requested",
    "invalid_image",
    "no_qr",
    "unreadable_qr",
    "partial",
    "decoded",
    "error",
]

# "unavailable" = OCR engine missing/failed; it never means "no text present".
OcrStatus = Literal["not_requested", "completed", "unavailable"]

StructureStatus = Literal["valid", "incomplete", "invalid", "unsupported"]

MismatchStatus = Literal[
    "contradiction",
    "consistent",
    "ambiguous",
    "not_assessed",  # the message language could not be resolved
    "insufficient_context",
    "not_applicable",
]

Verdict = Literal[
    "high_risk",
    "suspicious",
    "no_risk_indicators",
    "unable_to_verify",
    "not_applicable",
]

VerificationStatus = Literal["complete", "partial", "unable_to_verify", "not_applicable"]


class StatusNote(BaseModel):
    """Machine-readable code plus a human-readable explanation."""

    code: str
    message: str


class ValidationFinding(BaseModel):
    code: str
    severity: Literal["error", "warning", "unsupported"]
    field: Optional[str] = None
    message: str


class RiskIndicator(BaseModel):
    """A suspicious characteristic. `weight` is a heuristic severity, not a probability."""

    code: str
    weight: float = Field(ge=0.0, le=1.0)
    message: str


class PaymentValidation(BaseModel):
    structure_status: StructureStatus = "valid"
    findings: list[ValidationFinding] = Field(default_factory=list)
    # PRISM has no access to a VPA/merchant registry, so ownership is never verified.
    identity_status: Literal["not_verified"] = "not_verified"
    identity_note: str = (
        "Payee identity is not verified. A well-formed UPI ID, payee name or merchant code "
        "is supplied by whoever created the QR and does not prove who owns the account."
    )


class MandateTerms(BaseModel):
    recurrence: Optional[str] = None
    amount_rule: Optional[str] = None
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    is_recurring: Optional[bool] = None

DomainAgeStatus = Literal["known", "unknown", "no_domain"]


class PaymentIntentInfo(BaseModel):
    scheme: str = "upi"
    intent_action: Literal["pay", "collect", "mandate", "bharatqr_pay", "unknown"] = "unknown"
    vpa: Optional[str] = None
    payee_name: Optional[str] = None
    amount: Optional[float] = None
    currency: Optional[str] = "INR"
    merchant_code: Optional[str] = None
    transaction_ref: Optional[str] = None
    transaction_note: Optional[str] = None
    mode: Optional[str] = None
    min_amount: Optional[float] = None
    embedded_url: Optional[str] = None
    embedded_urls: list[str] = Field(default_factory=list)
    mandate: Optional[MandateTerms] = None
    action_summary: Optional[str] = None
    validation: PaymentValidation = Field(default_factory=PaymentValidation)
    risk_indicators: list[RiskIndicator] = Field(default_factory=list)
    is_merchant_code_present: bool = False
    raw_params: dict[str, str] = Field(default_factory=dict)
    risk_flags: list[str] = Field(default_factory=list)


class QrOccurrence(BaseModel):
    """One physical QR symbol; several may carry the same payload."""

    qr_index: int
    # Corner points [[x, y] * 4] in uploaded-image pixels, when the decoder reports them.
    bounding_box: Optional[list[list[int]]] = None


class QrPayloadItem(BaseModel):
    payload_index: int = 0
    occurrences: list[QrOccurrence] = Field(default_factory=list)
    analysis_status: Literal["analyzed", "unsupported", "payload_too_long"] = "analyzed"
    raw_payload: str
    decoder_engine: str = "unknown"
    preprocess_stage: str = "original"
    payload_type: PayloadType = "plain_text"
    payment_intent: Optional[PaymentIntentInfo] = None
    extracted_urls: list[str] = Field(default_factory=list)
    # None = this payload type has no QR/payment-specific checks, or it could not be assessed.
    qr_risk_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    qr_risk_reasons: list[str] = Field(default_factory=list)
    # None = consistency could not be determined (no usable claim to compare against).
    claim_mismatch_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    claim_mismatch_status: MismatchStatus = "insufficient_context"
    claim_mismatch_reasons: list[str] = Field(default_factory=list)


class MessageLanguage(BaseModel):
    """How the text compared with the QR was read. `status` is RLIM's processing status."""

    source: Literal["user_text", "ocr"]
    status: str
    languages: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class QrAnalysisResult(BaseModel):
    qr_detected: bool = False
    decode_status: DecodeStatus = "not_requested"
    qr_count: int = 0  # physical QR symbols decoded
    unique_payload_count: int = 0
    undecoded_qr_count: int = 0
    ocr_status: OcrStatus = "not_requested"
    ocr_text: str = ""
    payloads: list[QrPayloadItem] = Field(default_factory=list)
    qr_risk_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    risk_evidence: list[str] = Field(default_factory=list)
    qr_mismatch_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    mismatch_status: MismatchStatus = "not_applicable"
    mismatch_evidence: list[str] = Field(default_factory=list)
    message_languages: list[MessageLanguage] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class RedirectHop(BaseModel):
    hop_index: int
    url: str
    status_code: Optional[int] = None
    location: Optional[str] = None
    resolved_ip: Optional[str] = None
    blocked_reason: Optional[str] = None


class CredentialPaymentPromptEvidence(BaseModel):
    has_login_form: bool = False
    has_password_field: bool = False
    has_otp_pin_prompt: bool = False
    has_card_prompt: bool = False
    has_upi_payment_prompt: bool = False
    has_kyc_id_prompt: bool = False
    has_captcha_gate: bool = False
    has_login_wall: bool = False
    external_form_actions: list[str] = Field(default_factory=list)
    matched_indicators: list[str] = Field(default_factory=list)
    page_title: Optional[str] = None


class UrlAnalysisItem(BaseModel):
    original_url: str
    final_url: str
    effective_domain: Optional[str] = None
    final_domain: Optional[str] = None
    source: UrlSource = "text"
    sources: list[UrlSource] = Field(default_factory=list)
    qr_payload_indexes: list[int] = Field(default_factory=list)
    analysis_status: Literal["analyzed", "partial", "invalid_url", "unsupported_scheme", "error"] = "analyzed"
    incomplete_reason: Optional[str] = None
    url_risk_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    is_typosquat: bool = False
    is_homoglyph: bool = False
    is_punycode: bool = False
    is_shortener: bool = False
    is_raw_ip: bool = False
    is_hosted_phishing_platform: bool = False
    target_spoofed: Optional[str] = None
    similarity_score: float = 0.0
    domain_age_days: Optional[int] = None
    domain_age_status: DomainAgeStatus = "unknown"
    redirect_path: list[RedirectHop] = Field(default_factory=list)
    redirect_count: int = 0
    fetch_status: FetchStatus = "skipped"
    prompt_evidence: Optional[CredentialPaymentPromptEvidence] = None
    risk_reasons: list[str] = Field(default_factory=list)


class UrlAnalysisRequest(BaseModel):
    url: Optional[str] = None
    urls: list[str] = Field(default_factory=list)
    text: Optional[str] = None
    source: UrlSource = "text"
    # Opt-in; additionally requires PRISM_ENABLE_LIVE_FETCH=1 on the server.
    fetch_webpages: bool = False
    lookup_domain_age: bool = True


class LinkQrAnalysisResponse(BaseModel):
    """
    Scores are heuristic severities (0-1), not calibrated probabilities.
    None always means "not assessed" and must never be read as zero risk.
    """

    status: Literal["success", "partial", "inconclusive"] = "success"
    verification_status: VerificationStatus = "complete"
    verdict: Verdict = "no_risk_indicators"
    incomplete_reasons: list[StatusNote] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    safe_actions: list[str] = Field(default_factory=list)
    qr_risk_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    url_risk_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    qr_mismatch_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    domain_age_days: Optional[int] = None
    domain_age_status: DomainAgeStatus = "no_domain"
    primary_domain: Optional[str] = None
    qr_analysis: QrAnalysisResult = Field(default_factory=QrAnalysisResult)
    url_analyses: list[UrlAnalysisItem] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    safeguards_applied: list[str] = Field(
        default_factory=lambda: [
            "static_analysis_by_default",
            "no_form_submission",
            "no_login_or_captcha_bypass",
        ]
    )
    metadata: dict[str, Any] = Field(default_factory=dict)
