from __future__ import annotations
from collections import deque
from concurrent.futures import ThreadPoolExecutor

import cv2
import pytesseract
from PIL import Image
import re
import numpy as np

from layer2.module3.qr_decoder import fix_mixed_script, ocr_languages

OCR_WORKERS = 4

class VisionProcessor:
    def __init__(self):
        print("VisionProcessor initialized (OCR Only)")

    def extract_features(self, video_path: str, sample_rate_sec: float = 0.5) -> dict:
        """
        Extracts frames every `sample_rate_sec` and runs OCR on them.
        Returns the concatenated OCR text.
        """
        if not video_path:
            return {"ocr_text": ""}
            
        cap = cv2.VideoCapture(video_path)
        fps = cap.get(cv2.CAP_PROP_FPS)
        
        if fps == 0:
            return {"ocr_text": ""}
            
        frame_interval = max(1, int(fps * sample_rate_sec))
        
        pending = deque()  # frames being read, in order; kept short so long videos stay out of memory
        ocr_texts = []
        frame_count = 0

        with ThreadPoolExecutor(OCR_WORKERS) as pool:
            while cap.isOpened():
                ret, frame = cap.read()
                if not ret:
                    break
                if frame_count % frame_interval == 0:
                    pending.append(pool.submit(self._read_frame, frame))
                    if len(pending) > 2 * OCR_WORKERS:
                        ocr_texts.extend(pending.popleft().result())
                frame_count += 1
            for job in pending:
                ocr_texts.extend(job.result())

        cap.release()
        
        # Deduplicate and join OCR text while preserving chronological order
        unique_text = list(dict.fromkeys(ocr_texts))
        full_ocr_text = " ".join(unique_text)
        
        return {
            "ocr_text": full_ocr_text
        }

    @staticmethod
    def _read_frame(frame) -> list[str]:
        """Readable lines of text in one frame."""
        gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
        # Blur removes compression artifacts; Otsu gives Tesseract clear black and white
        blur = cv2.GaussianBlur(gray, (5,5), 0)
        _, thresh = cv2.threshold(blur, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        # PSM 3 (fully automatic page segmentation) reduces random noise from background pixels
        text = pytesseract.image_to_string(Image.fromarray(thresh), lang=ocr_languages(), config='--psm 3')

        lines = []
        for line in text.split('\n'):
            # Clean up random Tesseract noise (keep letters, Hindi/Marathi script, links and basic punctuation)
            cleaned = re.sub(r'[^a-zA-Z0-9\u0900-\u097F\s.,!?:/@%&=_₹-]', '', fix_mixed_script(line))
            words = cleaned.split()
            # Drop gibberish: at least 2 words (or a link), and 40% of them long enough
            if len(words) >= 2 or '://' in cleaned:
                long_words = [w for w in words if len(w) > (2 if '\u0900' <= w[0] <= '\u097F' else 3)]
                if len(long_words) / len(words) >= 0.4:
                    lines.append(" ".join(words))
        return lines
