from __future__ import annotations
import os
import json
import asyncio
import email
import email.policy
import io
import httpx
import tempfile
import shutil
import logging
from fastapi import APIRouter, HTTPException, Depends, UploadFile, File, Form, BackgroundTasks
from pydantic import BaseModel
from typing import Optional
from sqlalchemy.orm import Session

from layer3.central_brain import CentralBrain
from layer3.evidence_status import (
    LINK_QR, MEDIA, TEXT, Channel, gate_verdict, qr_model_input, read_response,
    redact_for_storage, require_score, safe_actions, text_score_without_url, unconfirmed_media,
)
from layer2.shared.url_intelligence import extract_urls_from_text, get_effective_domain
from layer3.scam_guide import guidance, scam_summary
from layer3.scripts.metadata_extractor import get_domain_age_days, get_domain_age_info
from layer3.scripts.llm_reporter import generate_threat_report
from layer3.db import get_db, ScanHistory, User
from layer3.auth_router import get_current_user, get_current_user_optional
from layer3.scripts.email_reporter import send_threat_report_email

log = logging.getLogger(__name__)

router = APIRouter(prefix="/brain", tags=["Central Brain Scoring Engine"])

# [Module 3 Integration] Image extensions routed to Link/QR/Payment analysis instead of FFmpeg media pipeline
_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".tif", ".tiff"}


def _is_image_upload(file: Optional[UploadFile]) -> bool:
    if file is None:
        return False
    ctype = (file.content_type or "").lower()
    if ctype.startswith("image/"):
        return True
    _, ext = os.path.splitext(file.filename or "")
    return ext.lower() in _IMAGE_EXTENSIONS


def _validate_service_url(name: str, url: str, fallback: str) -> str:
    """Validate a microservice URL and warn loudly if it contains unresolved
    shell variables (e.g. '$PORT') — a common Render env-var misconfiguration."""
    if "$" in url:
        log.error(
            "[CONFIG] %s=%r contains an unresolved shell variable. "
            "Render does not expand $VAR references inside env-var values. "
            "Set the full URL (e.g. https://your-service.onrender.com) in the "
            "Render dashboard, or delete the env var to use the auto-computed default. "
            "Falling back to %s.",
            name, url, fallback
        )
        return fallback
    return url


LAYER1_URL = _validate_service_url(
    "LAYER1_URL",
    os.getenv("LAYER1_URL", "http://localhost:8000"),
    "http://localhost:8000",
)
LAYER2_URL = _validate_service_url(
    "LAYER2_URL",
    os.getenv("LAYER2_URL", "http://localhost:8001"),
    "http://localhost:8001",
)

def _service_timeout(env_name: str, default_seconds: float) -> httpx.Timeout:
    """Bounded wait for one downstream call. Override per service through the environment."""
    try:
        seconds = float(os.getenv(env_name, "") or default_seconds)
    except ValueError:
        seconds = default_seconds
    return httpx.Timeout(max(1.0, seconds), connect=min(10.0, max(1.0, seconds)))


AUTH_TIMEOUT = _service_timeout("PRISM_AUTH_TIMEOUT", 60)
MEDIA_TIMEOUT = _service_timeout("PRISM_MEDIA_TIMEOUT", 600)      # long videos on CPU
TEXT_TIMEOUT = _service_timeout("PRISM_TEXT_TIMEOUT", 120)        # allows a model cold start
LINK_QR_TIMEOUT = _service_timeout("PRISM_LINK_QR_TIMEOUT", 120)  # allows a language-model cold start

# Initialize Central Brain globally
brain = CentralBrain()

class ScoreRequest(BaseModel):
    text_score: float
    video_score: float
    audio_score: float
    domain: Optional[str] = None
    is_authenticated_sender: int
    raw_text: Optional[str] = None
    # [Module 3 Integration] Optional fusion inputs
    # null means "not assessed", which is different from 0.0
    url_risk_score: Optional[float] = None
    qr_mismatch_score: Optional[float] = None
    link_qr_analysis: Optional[dict] = None

def _stored_score(result: dict) -> float:
    """final_score is NOT NULL; for Inconclusive scans `classification` is what matters."""
    score = result["threat_probability"]
    return result.get("provisional_score") or 0.0 if score is None else score


def _stored_evidence(result: dict, link_qr: Optional[dict]) -> Optional[str]:
    evidence = redact_for_storage(link_qr) or {}
    if result.get("incomplete_reasons") or result.get("authentication_conflict") or result.get("model_notice"):
        evidence["scan_status"] = {
            k: result.get(k) for k in ("analysis_status", "incomplete_reasons", "authentication_conflict", "model_notice")
        }
    for key in ("scam_analysis", "guidance", "input_type"):
        if result.get(key):
            evidence[key] = result[key]
    return json.dumps(evidence) if evidence else None


INPUT_TYPES = ("message", "qr", "conversation", "media")


def _read_document(path: str, filename: str) -> tuple[str, Optional[str]]:
    """Text of a PDF, email or text file, or the reason it could not be read."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(10_000_001)
        if len(data) > 10_000_000:
            return "", "The document is larger than 10 MB, so it was not read."
        suffix = os.path.splitext(filename)[1].lower()
        if suffix == ".pdf":
            import pdfplumber
            with pdfplumber.open(io.BytesIO(data)) as pdf:
                content = "\n".join(page.extract_text() or "" for page in pdf.pages[:20])
        elif suffix == ".eml":
            message = email.message_from_bytes(data, policy=email.policy.default)
            body = message.get_body(preferencelist=("plain", "html"))
            content = f"{message.get('subject', '')}\n{body.get_content() if body else ''}"
        else:
            content = data.decode("utf-8", "replace")
        return (content[:20000], None) if content.strip() else ("", "No readable text was found in the document.")
    except Exception as exc:
        log.warning("Document could not be read (%s).", type(exc).__name__)
        return "", "No readable text was found in the document."


@router.post("/orchestrate")
async def orchestrate_endpoint(
    background_tasks: BackgroundTasks,
    file: Optional[UploadFile] = File(None),
    text: Optional[str] = Form(None),
    domain: Optional[str] = Form(None),
    entity_id: Optional[str] = Form(None),
    signature: Optional[str] = Form(None),
    input_type: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    user: Optional[User] = Depends(get_current_user_optional)
):
    if not file and not text:
        raise HTTPException(status_code=400, detail="Must provide file or text")

    temp_file_path = None
    open_files = []
    is_image_file = _is_image_upload(file)
    is_document = bool(file) and os.path.splitext(file.filename or "")[1].lower() in (".pdf", ".eml", ".txt")
    document_text, document_error = "", None
    
    try:
        async with httpx.AsyncClient(timeout=AUTH_TIMEOUT) as client:
            tasks = []
            
            # 1. Layer 1 Auth
            auth_data = {}
            if text:
                auth_data["text"] = text
            if entity_id:
                auth_data["entity_id"] = entity_id
            if signature:
                auth_data["signature_b64"] = signature
    
            auth_files = None
            if file:
                # Spool to disk to avoid Out-Of-Memory errors with large videos
                with tempfile.NamedTemporaryFile(delete=False) as tmp:
                    shutil.copyfileobj(file.file, tmp)
                    temp_file_path = tmp.name
                    
                f1 = open(temp_file_path, "rb")
                open_files.append(f1)
                auth_files = {"file": (file.filename, f1, file.content_type)}
    
            tasks.append(client.post(f"{LAYER1_URL}/verify", data=auth_data, files=auth_files))
    
            # 2. Layer 2 Media (skip FFmpeg media pipeline for static QR/screenshot images)
            if is_document:
                document_text, document_error = await asyncio.to_thread(_read_document, temp_file_path, file.filename)
            if file and not is_image_file and not is_document:
                f2 = open(temp_file_path, "rb")
                open_files.append(f2)
                media_files = {"file": (file.filename, f2, file.content_type)}
                tasks.append(client.post(f"{LAYER2_URL}/analyze/media", files=media_files, timeout=MEDIA_TIMEOUT))
            else:
                tasks.append(asyncio.sleep(0))  # not requested

            # [Module 3 Integration] If an image/QR screenshot was uploaded, run Layer 2 Module 3 in parallel
            if file and is_image_file:
                f3 = open(temp_file_path, "rb")
                open_files.append(f3)
                qr_files = {"file": (file.filename, f3, file.content_type)}
                qr_form = {"text": text} if text else {}
                if domain:
                    qr_form["urls"] = domain
                tasks.append(client.post(f"{LAYER2_URL}/analyze/link-qr", data=qr_form, files=qr_files, timeout=LINK_QR_TIMEOUT))
            else:
                tasks.append(asyncio.sleep(0))  # not requested here
                
            # Wait for Auth, Media, and (if image) Link/QR to finish
            results = await asyncio.gather(*tasks, return_exceptions=True)
            auth_res, media_res, link_qr_res = results

            auth_channel = read_response("Sender authentication", auth_res)
            media_channel = read_response(MEDIA, media_res) if media_res is not None else Channel(MEDIA)
            link_qr_channel = read_response(LINK_QR, link_qr_res) if link_qr_res is not None else Channel(LINK_QR)
            text_channel = Channel(TEXT)

            auth_data = auth_channel.data or {}
            media_data = media_channel.data or {}
            if media_data.get("video_error"):
                media_channel.failure = "Video analysis did not complete."
            elif media_data.get("audio_error"):
                media_channel.failure = "Voice analysis did not complete."
            elif media_data.get("has_video") is False:
                media_channel.note = "We could not confirm who is speaking in this recording."
            for key in ("video_fake_score", "audio_fake_score"):
                require_score(media_channel, key)

            # 3. Combine initial text with OCR text, then run Layer 2 Text
            combined_text = "\n".join(t for t in (text, document_text) if t)
            is_ocr_only = not combined_text.strip()
            
            if media_data.get('extracted_ocr_text'):
                combined_text += "\n" + media_data['extracted_ocr_text']

            # [Module 3 Integration] Also include OCR text extracted from QR screenshots
            qr_ocr_text = ((link_qr_channel.data or {}).get("qr_analysis") or {}).get("ocr_text", "")
            if qr_ocr_text:
                combined_text += "\n" + qr_ocr_text

            # [Module 3 Integration] Run Link/QR URL analysis on combined_text when not already run on image
            if not is_image_file and (combined_text.strip() or domain):
                try:
                    link_form = {}
                    if combined_text.strip():
                        link_form["text"] = combined_text.strip()
                    if domain:
                        link_form["urls"] = domain
                    lq_res = await client.post(f"{LAYER2_URL}/analyze/link-qr", data=link_form, timeout=LINK_QR_TIMEOUT)
                except Exception as e:
                    lq_res = e
                link_qr_channel = read_response(LINK_QR, lq_res)

            if combined_text.strip():
                try:
                    src_type = "ocr" if is_ocr_only else "user_input"
                    text_res = await client.post(f"{LAYER2_URL}/analyze/text", json={"text": combined_text.strip(), "source_type": src_type}, timeout=TEXT_TIMEOUT)
                except Exception as e:
                    text_res = e
                text_channel = read_response(TEXT, text_res)
                if (text_channel.data or {}).get("error"):
                    text_channel.failure = "Text analysis did not complete."
                elif (text_channel.data or {}).get("analysis_status") == "degraded":
                    text_channel.note = (
                        "The text model is unavailable, so the wording of the text was not analysed."
                        if text_channel.data.get("degraded_reason") == "model_unavailable"
                        else "The language of the text could not be resolved, so its wording was not fully analysed."
                    )
                    if text_channel.data.get("final_text_score") is None:
                        text_channel.failure = text_channel.note
                require_score(text_channel, "final_text_score")

        if document_error:
            text_channel.requested, text_channel.failure = True, document_error
        channels = [link_qr_channel, text_channel, media_channel]
        for channel in [auth_channel, *channels]:
            if channel.failure:
                log.warning("[ORCHESTRATE] %s", channel.failure)

        link_qr_data = link_qr_channel.data or {}
        # None = not assessed. The model needs a number, so 0.0 is imputed for it below;
        # gate_verdict() then prevents an imputed value from supporting a "Safe" verdict.
        url_risk_score = link_qr_channel.score('url_risk_score')
        qr_mismatch_score = link_qr_channel.score('qr_mismatch_score')
        qr_risk_score = link_qr_channel.score('qr_risk_score')
        text_result = None if text_channel.failure else text_channel.score('final_text_score')
        if text_result is not None:
            text_result = text_score_without_url(text_channel.data, url_risk_score)
        txt_score = text_result or 0.0
        vid_score = media_channel.score('video_fake_score') or 0.0
        aud_score = media_channel.score('audio_fake_score') or 0.0
        
        is_auth = int(bool(auth_data.get('is_authenticated_sender') and auth_data.get('exact_match')))
        if file and text:
            is_auth = 0  # Layer 1 verified only the text, not the file

        # [Module 3 Integration] Prefer primary domain resolved by Module 3 (follows redirects/QR URLs)
        if not domain and link_qr_data.get("primary_domain"):
            domain = link_qr_data.get("primary_domain")
            
        # Extract domain from text if not provided
        if not domain and combined_text:
            found = extract_urls_from_text(combined_text)
            domain = get_effective_domain(found[0]) if found else None

        # Call Central Brain
        # Module 3 already attempted the lookup for its links; do not repeat it here
        age_status = link_qr_data.get("domain_age_status")
        if age_status == "known" and link_qr_data.get("domain_age_days") is not None:
            domain_age = int(link_qr_data["domain_age_days"])
        elif age_status == "unknown":
            domain_age = -1
        elif domain:
            domain_age = int((await asyncio.to_thread(get_domain_age_info, domain)).get("domain_age_days", -1))
        else:
            domain_age = get_domain_age_days(None)

        result = brain.calculate_final_threat(
            text_score=txt_score,
            video_score=vid_score,
            audio_score=aud_score,
            domain_age_days=domain_age,
            is_authenticated_sender=is_auth,
            url_risk_score=url_risk_score or 0.0,
            qr_mismatch_score=qr_model_input(link_qr_data, qr_mismatch_score),
        )
        gate_verdict(result, channels, link_qr_data, is_auth == 1)
        # Shown to the user, but does not change the verdict
        result["model_notice"] = (text_channel.data or {}).get("model_notice") if text_result is not None else None
        result["input_type"] = input_type if input_type in INPUT_TYPES else None
        result["scam_analysis"] = scam_summary(text_channel.data, link_qr_data)
        if is_auth == 1 and result["classification"] == "Safe":
            result["scam_analysis"]["types"] = []
        result["guidance"] = guidance(
            unconfirmed_media(result, text_channel, media_data) or result["classification"], result["scam_analysis"]["types"],
            has_link=link_qr_data is None or bool(link_qr_data.get("url_analyses")),
        )
        
        has_media = (file is not None) and (not is_image_file) and (not is_document)
        llm_report = await asyncio.to_thread(
            generate_threat_report,
            text_score=txt_score,
            video_score=vid_score,
            audio_score=aud_score,
            domain_age=domain_age,
            is_authenticated=is_auth,
            final_score=result["threat_probability"],
            raw_text=combined_text,
            has_media=has_media,
            url_risk_score=url_risk_score,
            qr_mismatch_score=qr_mismatch_score,
            link_qr_analysis=link_qr_data,
            qr_risk_score=qr_risk_score,
            result=result,
        )
        
        scan_record = ScanHistory(
            user_id=user.id if user else None,
            text_score=txt_score,
            video_score=vid_score,
            audio_score=aud_score,
            url_risk_score=url_risk_score,
            qr_mismatch_score=qr_mismatch_score,
            link_qr_evidence=_stored_evidence(result, link_qr_data),
            is_authenticated_sender=is_auth,
            domain=domain,
            raw_context_text=combined_text,
            final_score=_stored_score(result),
            classification=result["classification"],
            llm_threat_report=llm_report
        )
        db.add(scan_record)
        db.commit()
        db.refresh(scan_record)
        
        result["scan_id"] = scan_record.id
        result["llm_threat_report"] = llm_report
        result["link_qr_analysis"] = link_qr_data
        result["safe_actions"] = safe_actions(result, link_qr_data)
        # When the sender is cryptographically authenticated, zero out all
        # sub-scores in the response so the dashboard shows 0% everywhere
        # and no forensic red flags are raised. Raw scores are still stored
        # in the DB for audit purposes.
        if is_auth == 1 and result["classification"] == "Safe":
            result["features_used"] = {
                "video_score": 0.0,
                "audio_score": 0.0,
                "text_score": 0.0,
                "url_risk_score": 0.0,
                "qr_mismatch_score": 0.0,
                "qr_risk_score": qr_risk_score,
                "domain_age": domain_age,
                "is_auth": True
            }
        else:
            result["features_used"] = {
                # None = "Not checked": the video model did not run, or there is no video
                "video_score": None if media_data.get("video_error") or media_data.get("has_video") is False
                else media_channel.score('video_fake_score'),
                "audio_score": media_channel.score('audio_fake_score'),
                "text_score": text_result,
                "url_risk_score": url_risk_score,
                "qr_mismatch_score": qr_mismatch_score,
                "qr_risk_score": qr_risk_score,
                "domain_age": domain_age,
                "is_auth": bool(is_auth)
            }
        
        if user and user.email:
            background_tasks.add_task(send_threat_report_email, user.email, llm_report, result["threat_probability"], str(scan_record.id), result["features_used"])
            
        return result

    except BaseException as e:
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        for f in open_files:
            f.close()
        if temp_file_path and os.path.exists(temp_file_path):
            os.remove(temp_file_path)


@router.post("/score")
def score_endpoint(request: ScoreRequest, background_tasks: BackgroundTasks, db: Session = Depends(get_db), user: Optional[User] = Depends(get_current_user_optional)):
    """
    Accepts raw features from all PRISM microservices, dynamically looks up
    the domain age via WHOIS, and predicts the final threat classification.
    """
    try:
        # Omitted scores may be inside the Module 3 evidence; otherwise they stay "not assessed"
        evidence = Channel(LINK_QR, True, request.link_qr_analysis)
        if request.url_risk_score is None:
            request.url_risk_score = evidence.score("url_risk_score")
        if request.qr_mismatch_score is None:
            request.qr_mismatch_score = evidence.score("qr_mismatch_score")
        has_link = bool(request.domain or extract_urls_from_text(request.raw_text or ""))
        if has_link and request.url_risk_score is None:
            evidence.failure = "The link was not checked: no URL risk score was supplied."

        # 1. Dynamically extract domain age via WHOIS
        domain_age = get_domain_age_days(request.domain)
        
        # 2. Score via Random Forest
        result = brain.calculate_final_threat(
            text_score=request.text_score,
            video_score=request.video_score,
            audio_score=request.audio_score,
            domain_age_days=domain_age,
            is_authenticated_sender=request.is_authenticated_sender,
            url_risk_score=request.url_risk_score or 0.0,
            qr_mismatch_score=qr_model_input(request.link_qr_analysis, request.qr_mismatch_score),
        )
        # Scores were supplied by the caller, so text counts as assessed
        gate_verdict(
            result, [Channel(TEXT, True, {"final_text_score": request.text_score}), evidence],
            request.link_qr_analysis, request.is_authenticated_sender == 1,
        )
        
        # 3. Generate LLM Threat Report
        llm_report = generate_threat_report(
            text_score=result["features_used"]["text_score"],
            video_score=result["features_used"]["video_score"],
            audio_score=result["features_used"]["audio_score"],
            domain_age=domain_age,
            is_authenticated=request.is_authenticated_sender,
            final_score=result["threat_probability"],
            raw_text=request.raw_text,
            url_risk_score=request.url_risk_score,
            qr_mismatch_score=request.qr_mismatch_score,
            link_qr_analysis=request.link_qr_analysis,
            qr_risk_score=(request.link_qr_analysis or {}).get("qr_risk_score"),
            result=result,
        )
        
        # 4. Save to Database
        scan_record = ScanHistory(
            user_id=user.id if user else None,
            text_score=result["features_used"]["text_score"],
            video_score=result["features_used"]["video_score"],
            audio_score=result["features_used"]["audio_score"],
            url_risk_score=request.url_risk_score,
            qr_mismatch_score=request.qr_mismatch_score,
            link_qr_evidence=_stored_evidence(result, request.link_qr_analysis),
            is_authenticated_sender=request.is_authenticated_sender,
            domain=request.domain,
            raw_context_text=request.raw_text,
            final_score=_stored_score(result),
            classification=result["classification"],
            llm_threat_report=llm_report
        )
        db.add(scan_record)
        db.commit()
        db.refresh(scan_record)
        
        result["scan_id"] = scan_record.id
        result["llm_threat_report"] = llm_report
        result["safe_actions"] = safe_actions(result, request.link_qr_analysis)
        if request.link_qr_analysis is not None:
            result["link_qr_analysis"] = request.link_qr_analysis
        if request.is_authenticated_sender == 1 and result["classification"] == "Safe":
            result["features_used"] = {
                "video_score": 0.0,
                "audio_score": 0.0,
                "text_score": 0.0,
                "url_risk_score": 0.0,
                "qr_mismatch_score": 0.0,
                "is_auth": True
            }
        else:
            result["features_used"] = {
                "video_score": result["features_used"]["video_score"],
                "audio_score": result["features_used"]["audio_score"],
                "text_score": result["features_used"]["text_score"],
                "url_risk_score": request.url_risk_score,
                "qr_mismatch_score": request.qr_mismatch_score,
                "is_auth": bool(request.is_authenticated_sender)
            }
        
        if user and user.email:
            background_tasks.add_task(send_threat_report_email, user.email, llm_report, result["threat_probability"], str(scan_record.id), result["features_used"])
        
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/history")
def get_history(db: Session = Depends(get_db), limit: int = 50, user: User = Depends(get_current_user)):
    """Fetch recent scans for the history tab."""
    scans = db.query(ScanHistory).filter(ScanHistory.user_id == user.id).order_by(ScanHistory.timestamp.desc()).limit(limit).all()
    return scans

@router.get("/report/{scan_id}")
def get_report(scan_id: str, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Fetch a detailed threat report by scan ID."""
    scan = db.query(ScanHistory).filter(ScanHistory.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.user_id != user.id:
        raise HTTPException(status_code=403, detail="Not authorized to view this scan")
    return scan
