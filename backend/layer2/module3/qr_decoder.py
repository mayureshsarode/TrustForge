"""
qr_decoder.py
=============
PRISM | Layer 2 | Module 3: QR Code Analysis (Stages 1 & 2)
0. Upload validation (size, declared type, real format, pixel limits) before pixel decoding
1. Image preprocessing (grayscale, CLAHE, multi-scale upscale, Otsu, adaptive, inverted)
2. QR decode using ZXing-C++ with OpenCV QRCodeDetector fallback
Plus optional Tesseract OCR on the surrounding screenshot for claim-vs-payload context.
"""

from __future__ import annotations

import functools
import re
import io
import logging
import math
import os
import subprocess
import warnings
from dataclasses import dataclass, field
from itertools import combinations
from typing import Optional

import cv2
import numpy as np
from PIL import Image, ImageOps

log = logging.getLogger(__name__)

try:
    import zxingcpp  # type: ignore
    _HAS_ZXING = True
except Exception:
    zxingcpp = None
    _HAS_ZXING = False

try:
    import pytesseract  # type: ignore
    _HAS_PYTESSERACT = True
except Exception:
    pytesseract = None
    _HAS_PYTESSERACT = False


MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 25_000_000   # checked from the header, before pixel data is decoded
MAX_IMAGE_SIDE = 10_000
MAX_IMAGE_DIM = 2400            # working resolution; larger images are downscaled
MAX_PAYLOAD_CHARS = 4096
MAX_QR_OCCURRENCES = 20

ALLOWED_FORMATS = ("PNG", "JPEG", "WEBP")
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_MIME_TYPES = {"image/png", "image/jpeg", "image/jpg", "image/webp"}
_UNDECLARED_MIME_TYPES = {"", "application/octet-stream", "binary/octet-stream"}

Box = list  # four [x, y] corner points


class ImageValidationError(ValueError):
    """The upload is not an acceptable image. `code` is stable and machine-readable."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class DecodedQr:
    raw_payload: str
    decoder_engine: str
    preprocess_stage: str
    bounding_box: Optional[Box] = None


@dataclass
class QrDecodeOutcome:
    """`status` is one of schemas.DecodeStatus. `occurrences` has one entry per physical QR."""

    status: str
    occurrences: list[DecodedQr] = field(default_factory=list)
    undecoded_count: int = 0
    truncated: bool = False


def validate_declared_type(filename: Optional[str], content_type: Optional[str]) -> None:
    """Reject uploads whose name or MIME type is not a supported image type."""
    ext = os.path.splitext(filename or "")[1].lower()
    if ext and ext not in ALLOWED_EXTENSIONS:
        raise ImageValidationError("unsupported_extension", "Only PNG, JPG, JPEG and WEBP images are supported.")
    mime = (content_type or "").split(";")[0].strip().lower()
    if mime not in _UNDECLARED_MIME_TYPES and mime not in ALLOWED_MIME_TYPES:
        raise ImageValidationError("unsupported_mime_type", "Only PNG, JPG, JPEG and WEBP images are supported.")


_EXTENSION_FORMATS = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".webp": "WEBP"}
_MIME_FORMATS = {"image/png": "PNG", "image/jpeg": "JPEG", "image/jpg": "JPEG", "image/webp": "WEBP"}


def validate_actual_format(image_bytes: bytes, filename: Optional[str], content_type: Optional[str]) -> None:
    """Reject an image whose content differs from its declared extension or MIME type."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", Image.DecompressionBombWarning)
            actual = Image.open(io.BytesIO(image_bytes), formats=ALLOWED_FORMATS).format
    except Exception:
        return  # load_validated_image reports unreadable images
    ext = os.path.splitext(filename or "")[1].lower()
    mime = (content_type or "").split(";")[0].strip().lower()
    for declared in (_EXTENSION_FORMATS.get(ext), _MIME_FORMATS.get(mime)):
        if declared and declared != actual:
            raise ImageValidationError(
                "image_type_mismatch",
                f"The file is labelled {declared} but contains a {actual} image. Save it as {declared} or rename it.",
            )


def load_validated_image(image_bytes: bytes) -> tuple[np.ndarray, float]:
    """
    Validate then decode image bytes. Returns (BGR array, scale), where scale is
    working size / uploaded size. Raises ImageValidationError if unacceptable.
    """
    if not image_bytes:
        raise ImageValidationError("empty_file", "The uploaded image is empty.")
    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise ImageValidationError("file_too_large", "The image is larger than the 5 MB limit.")

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", Image.DecompressionBombWarning)  # stricter limit below
            img = Image.open(io.BytesIO(image_bytes), formats=ALLOWED_FORMATS)
    except Exception as exc:
        raise ImageValidationError("invalid_image", "The file is not a readable PNG, JPEG or WEBP image.") from exc

    width, height = img.size
    if width * height > MAX_IMAGE_PIXELS or max(width, height) > MAX_IMAGE_SIDE:
        raise ImageValidationError("image_dimensions_too_large", "The image dimensions exceed the safe limit.")

    try:
        img = ImageOps.exif_transpose(img)
        if img.mode in ("RGBA", "LA", "PA") or "transparency" in img.info:
            # Transparent QR stickers must be read against white, not black
            rgba = img.convert("RGBA")
            img = Image.alpha_composite(Image.new("RGBA", rgba.size, "white"), rgba)
        rgb = np.asarray(img.convert("RGB"))
    except Exception as exc:
        raise ImageValidationError("invalid_image", "The image is corrupted or truncated.") from exc

    bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    longest = max(bgr.shape[:2])
    scale = min(1.0, MAX_IMAGE_DIM / float(longest))
    if scale < 1.0:
        size = (max(1, int(bgr.shape[1] * scale)), max(1, int(bgr.shape[0] * scale)))
        bgr = cv2.resize(bgr, size, interpolation=cv2.INTER_AREA)
    return bgr, scale


def load_image_from_bytes(image_bytes: bytes) -> Optional[np.ndarray]:
    """Compatibility helper: BGR array, or None when the bytes are not a supported image."""
    try:
        return load_validated_image(image_bytes)[0]
    except ImageValidationError as exc:
        if exc.code in ("file_too_large", "image_dimensions_too_large"):
            raise
        return None


_UPSCALE_PAD = 20
_UPSCALE_FACTOR = 2.0


def generate_preprocessed_variants(image: np.ndarray) -> list[tuple[str, np.ndarray]]:
    """
    Produce progressive image variants to recover QR codes from compressed
    WhatsApp screenshots, low-contrast photos, small crops, or dark-mode UIs.
    """
    variants: list[tuple[str, np.ndarray]] = [("original", image)]

    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY) if image.ndim == 3 else image
    variants.append(("grayscale", gray))

    # Contrast enhancement (CLAHE)
    clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
    enhanced = clahe.apply(gray)
    variants.append(("clahe", enhanced))

    # Upscale small/compressed images with quiet-zone padding
    h, w = gray.shape[:2]
    if min(h, w) < 900:
        padded = cv2.copyMakeBorder(
            enhanced, _UPSCALE_PAD, _UPSCALE_PAD, _UPSCALE_PAD, _UPSCALE_PAD, cv2.BORDER_CONSTANT, value=255
        )
        upscaled = cv2.resize(padded, (0, 0), fx=_UPSCALE_FACTOR, fy=_UPSCALE_FACTOR, interpolation=cv2.INTER_CUBIC)
        variants.append(("upscaled_2x", upscaled))

    # Otsu binarization
    blurred = cv2.GaussianBlur(enhanced, (3, 3), 0)
    _, otsu = cv2.threshold(blurred, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    variants.append(("otsu_binary", otsu))

    # Adaptive Gaussian thresholding (handles uneven lighting on photographed screens)
    adaptive = cv2.adaptiveThreshold(
        enhanced,
        255,
        cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
        cv2.THRESH_BINARY,
        31,
        7,
    )
    variants.append(("adaptive_binary", adaptive))

    # Inverted polarity (dark-mode QR codes with light modules on dark background)
    inverted = cv2.bitwise_not(otsu)
    variants.append(("inverted", inverted))

    return variants


def _to_box(points, stage: str) -> Optional[Box]:
    """Map corner points from a preprocessing variant back to working-image coordinates."""
    if points is None:
        return None
    pad, factor = (_UPSCALE_PAD, _UPSCALE_FACTOR) if stage == "upscaled_2x" else (0, 1.0)
    return [[float(x) / factor - pad, float(y) / factor - pad] for x, y in points]


def _bounds(box: Box) -> tuple[float, float, float, float]:
    xs, ys = [p[0] for p in box], [p[1] for p in box]
    return min(xs), min(ys), max(xs), max(ys)


def _same_place(a: Optional[Box], b: Optional[Box]) -> bool:
    """True when two detections are the same physical symbol (either centre lies inside the other)."""
    if a is None or b is None:
        return False

    def centre_inside(inner: Box, outer: Box) -> bool:
        x0, y0, x1, y1 = _bounds(inner)
        ox0, oy0, ox1, oy1 = _bounds(outer)
        return ox0 <= (x0 + x1) / 2 <= ox1 and oy0 <= (y0 + y1) / 2 <= oy1

    return centre_inside(a, b) or centre_inside(b, a)


def _decode_with_zxing(img: np.ndarray, stage: str) -> list[DecodedQr]:
    if not _HAS_ZXING or zxingcpp is None:
        return []
    found: list[DecodedQr] = []
    try:
        for bc in zxingcpp.read_barcodes(img, formats=zxingcpp.BarcodeFormat.QRCode):
            pos = bc.position
            corners = (pos.top_left, pos.top_right, pos.bottom_right, pos.bottom_left)
            text = (bc.text or "").strip()
            if text:
                found.append(DecodedQr(text, "zxing-cpp", stage, _to_box([(p.x, p.y) for p in corners], stage)))
    except Exception as exc:
        log.debug("zxing-cpp decode error on stage %s: %s", stage, exc)
    return found


def _decode_with_opencv(img: np.ndarray, stage: str) -> list[DecodedQr]:
    found: list[DecodedQr] = []
    try:
        ok, texts, points, _ = cv2.QRCodeDetector().detectAndDecodeMulti(img)
        if ok and points is not None:
            for text, quad in zip(texts, points):
                if (text or "").strip():
                    found.append(DecodedQr(text.strip(), "opencv-qr", stage, _to_box(quad, stage)))
    except Exception as exc:
        log.debug("OpenCV detectAndDecodeMulti error on stage %s: %s", stage, exc)

    if not found:
        try:
            text, points, _ = cv2.QRCodeDetector().detectAndDecode(img)
            if (text or "").strip():
                box = _to_box(points[0], stage) if points is not None and len(points) else None
                found.append(DecodedQr(text.strip(), "opencv-qr", stage, box))
        except Exception as exc:
            log.debug("OpenCV detectAndDecode error on stage %s: %s", stage, exc)
    return found


def _count_unread_qr(binary: np.ndarray, decoded_boxes: list[Box]) -> int:
    """
    Count QR codes that are visibly present but were not decoded, by finding the
    three corner finder patterns (a square hole around a centred 3/5-size square)
    outside every decoded symbol. `binary` has dark modules as foreground.
    """
    contours, tree = cv2.findContours(binary, cv2.RETR_TREE, cv2.CHAIN_APPROX_SIMPLE)
    if tree is None:
        return 0
    corners: list[tuple[float, float, float]] = []  # centre x, centre y, hole size
    for idx, contour in enumerate(contours):
        core, parent = tree[0][idx][2], tree[0][idx][3]
        if parent < 0 or core < 0 or tree[0][core][0] >= 0 or tree[0][core][1] >= 0 or tree[0][core][2] >= 0:
            continue  # need exactly one solid shape inside the hole
        (cx, cy), (w, h), _ = cv2.minAreaRect(contour)
        (ix, iy), (iw, ih), _ = cv2.minAreaRect(contours[core])
        size = max(w, h)
        if min(w, h) < 8 or size > 1.25 * min(w, h) or min(iw, ih) <= 0 or max(iw, ih) > 1.25 * min(iw, ih):
            continue
        if not 0.4 < max(iw, ih) / size < 0.75 or abs(cx - ix) + abs(cy - iy) > 0.15 * size:
            continue
        if any(x0 <= cx <= x1 and y0 <= cy <= y1 for x0, y0, x1, y1 in map(_bounds, decoded_boxes)):
            continue
        corners.append((cx, cy, size))

    # Three equal patterns forming a right-angled isosceles triangle make one QR
    count, used = 0, set()
    for trio in combinations(range(min(len(corners), 24)), 3):
        if used & set(trio):
            continue
        points = [corners[i] for i in trio]
        sizes = [p[2] for p in points]
        near, mid, far = sorted(math.dist(p[:2], q[:2]) for p, q in combinations(points, 2))
        if (
            max(sizes) <= 1.25 * min(sizes)
            and near >= 2.2 * max(sizes)
            and mid <= 1.2 * near
            and 1.25 * near <= far <= 1.6 * near
        ):
            count += 1
            used |= set(trio)
    return count


def decode_qr_image(image_bytes: bytes) -> QrDecodeOutcome:
    """
    Decode every physical QR code in an upload.
    Raises ImageValidationError when the upload itself is unacceptable.
    """
    img, scale = load_validated_image(image_bytes)
    return decode_qr_array(img, scale)


def decode_qr_array(img: np.ndarray, scale: float = 1.0) -> QrDecodeOutcome:
    occurrences: list[DecodedQr] = []

    def merge(items: list[DecodedQr]) -> None:
        for item in items:
            duplicate = any(
                _same_place(item.bounding_box, seen.bounding_box)
                or (item.raw_payload == seen.raw_payload and None in (item.bounding_box, seen.bounding_box))
                for seen in occurrences
            )
            if not duplicate:
                occurrences.append(item)

    variants = generate_preprocessed_variants(img)
    # Every stage runs even after a hit, so an easy QR cannot hide a harder one.
    for stage, variant in variants:
        merge(_decode_with_zxing(variant, stage))

    # OpenCV reads some codes ZXing misses: one complementary pass always,
    # the remaining stages only while nothing has been decoded.
    for stage, variant in sorted(variants, key=lambda v: v[0] != "grayscale"):
        if stage != "grayscale" and occurrences:
            break
        merge(_decode_with_opencv(variant, stage))

    decoded_boxes = [o.bounding_box for o in occurrences if o.bounding_box]
    unread = 0
    if len(decoded_boxes) == len(occurrences):  # otherwise a decoded QR could be miscounted
        unread = _count_unread_qr(dict(variants)["inverted"], decoded_boxes)

    # Report corners in uploaded-image pixels
    located = [
        DecodedQr(
            o.raw_payload, o.decoder_engine, o.preprocess_stage,
            [[round(x / scale), round(y / scale)] for x, y in o.bounding_box] if o.bounding_box else None,
        )
        for o in occurrences
    ]
    truncated = len(located) > MAX_QR_OCCURRENCES
    if located:
        status = "partial" if unread or truncated else "decoded"
    else:
        status = "unreadable_qr" if unread else "no_qr"
    return QrDecodeOutcome(status, located[:MAX_QR_OCCURRENCES], unread, truncated)


def decode_qr_from_bytes(image_bytes: bytes) -> list[DecodedQr]:
    """Compatibility helper: one entry per distinct payload; empty list for unreadable images."""
    try:
        outcome = decode_qr_image(image_bytes)
    except ImageValidationError as exc:
        if exc.code in ("file_too_large", "image_dimensions_too_large"):
            raise
        return []
    unique: dict[str, DecodedQr] = {}
    for item in outcome.occurrences:
        unique.setdefault(item.raw_payload, item)
    return list(unique.values())


_DEVANAGARI = re.compile(r"[\u0900-\u097F]")
_LINK_AT_LINE_END = re.compile(r"(https?://([^\s/]*)\S*)[ \t]*\r?\n[ \t]*(\S+)", re.I)


def fix_mixed_script(text: str) -> str:
    """Undo two mistakes of the Hindi/Marathi reader: "OTP" read as "017", and stray marks in English text."""
    if len(_DEVANAGARI.findall(text)) < 8:
        return _DEVANAGARI.sub("", text)
    return re.sub(r"(?<![\w,.])[0O][1TI][7P](?![\w,.])", "OTP", text)


def join_ocr_lines(text: str) -> str:
    """One line of text, with links that a screenshot wrapped over two lines put back together."""
    def rejoin(match: re.Match) -> str:
        link, host, following = match.groups()
        unfinished = "." not in host.rstrip(".") or link[-1] in "/."
        if link[-1] in "-_=&%?" or (unfinished and re.search(r"[./=?_\-]\w", following)):
            return link + following
        return f"{link} {following}"

    return " ".join(_LINK_AT_LINE_END.sub(rejoin, fix_mixed_script(text)).split())


@functools.lru_cache(maxsize=1)
def ocr_languages() -> str:
    """English plus Hindi and Marathi when their Tesseract data is installed."""
    try:
        listed = subprocess.run(["tesseract", "--list-langs"], capture_output=True, timeout=5, check=False)
        installed = listed.stdout.decode("utf-8", errors="replace").split()
    except Exception:
        installed = []
    return "+".join(["eng"] + [lang for lang in ("hin", "mar") if lang in installed])


def run_ocr(img: np.ndarray, timeout: float = 8.0) -> tuple[str, str]:
    """
    OCR the text around the QR. Returns (text, status) where status "unavailable"
    means the OCR engine is missing or failed, as opposed to finding no text.
    """
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if img.ndim == 3 else img
    _, binary = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)

    if _HAS_PYTESSERACT and pytesseract is not None:
        try:
            return join_ocr_lines(pytesseract.image_to_string(binary, lang=ocr_languages(), timeout=timeout)), "completed"
        except Exception as exc:
            log.debug("pytesseract OCR unavailable or failed: %s", exc)

    # CLI fallback; the image is piped so nothing is written to disk
    try:
        ok, png = cv2.imencode(".png", binary)
        proc = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", ocr_languages(), "--psm", "6"],
            input=png.tobytes() if ok else b"", capture_output=True, timeout=timeout, check=False,
        )
        if proc.returncode == 0:
            return join_ocr_lines(proc.stdout.decode("utf-8", errors="replace")), "completed"
    except FileNotFoundError:
        log.debug("Tesseract binary not installed; skipping screenshot OCR.")
    except Exception as exc:
        log.debug("Tesseract CLI fallback failed: %s", exc)
    return "", "unavailable"


def extract_ocr_text_from_bytes(image_bytes: bytes, timeout: float = 8.0) -> str:
    """Compatibility helper: OCR text, or an empty string if unavailable."""
    img = load_image_from_bytes(image_bytes)
    return run_ocr(img, timeout)[0] if img is not None else ""
