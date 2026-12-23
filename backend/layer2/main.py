from __future__ import annotations
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from layer2.module1.router import router as text_router
# [Module 3 Integration] Graceful fallback when heavy Module 2 audio/video deps (e.g. librosa) are absent locally
import logging as _logging
try:
    from layer2.module2.router import router as media_router
except ModuleNotFoundError as _exc:
    media_router = None
    _logging.getLogger("layer2.main").warning(
        "Module 2 (media deepfake) skipped because dependency is missing: %s", _exc
    )
# [Module 3 Integration]
from layer2.module3.router import router as link_qr_router

app = FastAPI(
    title="TrustForge AI Threat Detection Engine",
    description="Layer 2: Artificial Intelligence models for analyzing Text, Videos, and Audio for phishing and deepfakes.",
    version="0.1.0",
)

# Enable CORS for the React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(text_router)
if media_router is not None:
    app.include_router(media_router)
# [Module 3 Integration]
app.include_router(link_qr_router)

@app.get("/health")
def health():
    return {"status": "ok", "service": "prism-ai-layer", "layer": 2}
