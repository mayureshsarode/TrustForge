"""
router.py
=========
PRISM | Layer 2 | Module 3: FastAPI Router for Link, QR & Payment Analysis
Exposes:
- POST /analyze/qr
- POST /analyze/url
- POST /analyze/link-qr (unified endpoint consumed by Layer 3 orchestration)
"""

from __future__ import annotations

import json
import logging
from typing import Optional
from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from layer2.module3.pipeline import LinkQrPaymentPipeline
from layer2.module3.qr_decoder import (
    MAX_IMAGE_BYTES,
    ImageValidationError,
    load_validated_image,
    validate_actual_format,
    validate_declared_type,
)
from layer2.module3.schemas import LinkQrAnalysisResponse, UrlAnalysisRequest

log = logging.getLogger(__name__)

router = APIRouter(prefix="/analyze", tags=["Link, QR & Payment Analysis (Module 3)"])

pipeline = LinkQrPaymentPipeline()


def _parse_urls_form_field(urls_raw: Optional[str]) -> list[str]:
    if not urls_raw or not urls_raw.strip():
        return []
    stripped = urls_raw.strip()
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return [str(u).strip() for u in parsed if str(u).strip()]
        except Exception:
            pass
    return [u.strip() for u in stripped.replace("\n", ",").split(",") if u.strip()]


async def _read_image_upload(file: UploadFile) -> bytes:
    """Read at most the size limit; raises ImageValidationError for an unacceptable upload."""
    validate_declared_type(file.filename, file.content_type)
    data = bytearray()
    while chunk := await file.read(64 * 1024):
        data.extend(chunk)
        if len(data) > MAX_IMAGE_BYTES:
            raise ImageValidationError("file_too_large", "The image is larger than the 5 MB limit.")
    if not data:
        raise ImageValidationError("empty_file", "The uploaded image is empty.")
    validate_actual_format(bytes(data), file.filename, file.content_type)
    return bytes(data)


_ERROR_STATUS = {
    "image_type_mismatch": 415,
    "empty_file": 400,
    "file_too_large": 413,
    "image_dimensions_too_large": 413,
    "unsupported_extension": 415,
    "unsupported_mime_type": 415,
    "invalid_image": 422,
}


def _internal_error() -> HTTPException:
    log.exception("Link/QR analysis failed")
    return HTTPException(status_code=500, detail="Link/QR analysis failed.")


@router.post("/qr", response_model=LinkQrAnalysisResponse)
async def analyze_qr_endpoint(
    file: UploadFile = File(...),
    context_text: Optional[str] = Form(None),
    fetch_webpages: bool = Form(False),
    lookup_domain_age: bool = Form(True),
):
    """
    Analyze an uploaded QR code image (with optional accompanying claim text).
    Decodes QR payloads, classifies URL vs UPI payment intent, checks claim-vs-payload
    mismatches, and assesses any extracted URLs. An unacceptable image is an HTTP 4xx error
    with detail {code, message}.
    """
    try:
        image_bytes = await _read_image_upload(file)
        load_validated_image(image_bytes)
    except ImageValidationError as exc:
        raise HTTPException(
            status_code=_ERROR_STATUS.get(exc.code, 422), detail={"code": exc.code, "message": str(exc)}
        )

    try:
        return await pipeline.analyze(
            image_bytes=image_bytes,
            text=context_text,
            fetch_webpages=fetch_webpages,
            lookup_domain_age=lookup_domain_age,
        )
    except Exception:
        raise _internal_error()


@router.post("/url", response_model=LinkQrAnalysisResponse)
async def analyze_url_endpoint(request: UrlAnalysisRequest):
    """
    Analyze one or more URLs (or raw text containing URLs) for typosquatting,
    Unicode homoglyphs, SSRF-safe bounded redirect chains, and credential/payment prompts.
    """
    explicit: list[str] = list(request.urls or [])
    if request.url and request.url.strip():
        explicit.insert(0, request.url.strip())

    if not explicit and not (request.text and request.text.strip()):
        raise HTTPException(status_code=400, detail="Must provide url, urls, or text.")

    try:
        return await pipeline.analyze(
            text=request.text,
            explicit_urls=explicit,
            fetch_webpages=request.fetch_webpages,
            lookup_domain_age=request.lookup_domain_age,
        )
    except Exception:
        raise _internal_error()


@router.post("/link-qr", response_model=LinkQrAnalysisResponse)
async def analyze_link_qr_endpoint(
    file: Optional[UploadFile] = File(None),
    text: Optional[str] = Form(None),
    urls: Optional[str] = Form(None),
    fetch_webpages: bool = Form(False),
    lookup_domain_age: bool = Form(True),
):
    """
    Unified entry point for Layer 3 orchestration.
    Accepts any combination of QR image file, accompanying message/OCR text, and URL list.
    A rejected image is reported in the response (decode_status "invalid_image") rather than
    as an HTTP error, so that findings from the text and links are not lost.
    """
    image_bytes: Optional[bytes] = None
    image_error: Optional[ImageValidationError] = None
    if file is not None:
        try:
            image_bytes = await _read_image_upload(file)
        except ImageValidationError as exc:
            image_error = exc
    explicit_urls = _parse_urls_form_field(urls)

    if file is None and not (text and text.strip()) and not explicit_urls:
        raise HTTPException(status_code=400, detail="Must provide file, text, or urls.")

    try:
        return await pipeline.analyze(
            image_bytes=image_bytes,
            image_error=image_error,
            text=text,
            explicit_urls=explicit_urls,
            fetch_webpages=fetch_webpages,
            lookup_domain_age=lookup_domain_age,
        )
    except Exception:
        raise _internal_error()
