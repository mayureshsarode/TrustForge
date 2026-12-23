from __future__ import annotations
import os
import uuid
import tempfile
from fastapi import APIRouter, UploadFile, File, HTTPException
from pydantic import BaseModel
import shutil

from layer2.module2.media_ingest import MediaIngestor
from layer2.module2.vision_processing import VisionProcessor
from layer2.module2.audio_processing import AudioProcessor
from layer2.module2.deepfake_scoring import DeepfakeScoringEngine

router = APIRouter(prefix="/analyze", tags=["Media Deepfake Detection"])

# Initialize all components
ingestor = MediaIngestor()
vision_processor = VisionProcessor()
audio_processor = AudioProcessor()
scoring_engine = DeepfakeScoringEngine()

@router.post("/media")
def analyze_media_endpoint(file: UploadFile = File(...)):
    """
    Receives an uploaded media file (.mp4, .wav).
    1. Splits video and audio.
    2. Extracts faces and OCR text.
    3. Runs Deepfake inference on both channels.
    """
    # 1. Save the uploaded file temporarily
    temp_dir = tempfile.mkdtemp()
    local_ingestor = MediaIngestor(upload_dir=temp_dir)
    _, ext = os.path.splitext(file.filename)
    secure_filename = f"{uuid.uuid4().hex}{ext}"
    file_location = os.path.join(temp_dir, secure_filename)
    
    with open(file_location, "wb+") as file_object:
        shutil.copyfileobj(file.file, file_object)
        
    try:
        # 2. Split Media
        media_paths = local_ingestor.process_upload(file_location)
        
        vision_score = 0.0
        audio_score = 0.0
        extracted_text = ""
        audio_transcript = ""
        vid_results = {}
        aud_results = {}
        
        # 3. Vision Pipeline
        if media_paths.get("has_video"):
            print("Processing Vision Pipeline...")
            vision_data = vision_processor.extract_features(media_paths["video_only"])
            extracted_text = vision_data.get("ocr_text", "")
            
            # Score the video natively using DeepGuard
            vid_results = scoring_engine.score_video(media_paths["video_only"])
            vision_score = vid_results.get("overall_score", 0.0)
            
        # 4. Audio Pipeline
        if media_paths.get("has_audio"):
            print("Processing Audio Pipeline...")
            audio_path = media_paths["audio_only"]
            audio_tensor = audio_processor.extract_features(audio_path)
            
            # Score the audio
            aud_results = scoring_engine.score_audio(audio_tensor)
            audio_score = aud_results.get("overall_score", 0.0)
            
            # Transcribe the audio
            audio_transcript = audio_processor.transcribe(audio_path)
            if audio_transcript:
                # No labels here: they were read as part of the message and broke language detection
                extracted_text = "\n\n".join(t for t in (audio_transcript, extracted_text) if t)

        return {
            "status": "success",
            "video_fake_score": vision_score,
            "audio_fake_score": audio_score,
            "extracted_ocr_text": extracted_text,
            "speech_unread": bool(media_paths.get("has_audio")) and not audio_transcript,
            "has_video": bool(media_paths.get("has_video")),
            "video_error": vid_results.get("error"),
            "audio_error": aud_results.get("error"),
            "raw_results": vid_results.get("raw_results")
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    
    finally:
        # Cleanup temporary files to prevent disk exhaustion
        if os.path.exists(temp_dir):
            shutil.rmtree(temp_dir)
