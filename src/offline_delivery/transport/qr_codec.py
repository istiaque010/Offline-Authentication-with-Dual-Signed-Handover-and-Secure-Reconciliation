"""Real QR PNG generation (qrcode) and pixel decoding (OpenCV QRCodeDetector)."""
from __future__ import annotations

import io
import time
from dataclasses import dataclass

import cv2
import numpy as np
import qrcode
from qrcode.exceptions import DataOverflowError

ECC = {
    "L": qrcode.constants.ERROR_CORRECT_L,
    "M": qrcode.constants.ERROR_CORRECT_M,
    "Q": qrcode.constants.ERROR_CORRECT_Q,
    "H": qrcode.constants.ERROR_CORRECT_H,
}

# Decoder choice (docs/DECISIONS.md D-05): OpenCV's classic QRCodeDetector failed on
# 3-30 % of *clean* generated PNGs (version 13-22) in our environment; the OpenCV
# QRCodeDetectorAruco decoded 100 % at similar cost, so it is the default.
DECODER = "aruco"
_detectors: dict[str, object] = {}


def _det(kind: str | None = None):
    kind = kind or DECODER
    if kind not in _detectors:
        _detectors[kind] = cv2.QRCodeDetectorAruco() if kind == "aruco" else cv2.QRCodeDetector()
    return _detectors[kind]


class QrCapacityError(ValueError):
    pass


@dataclass
class EncodedQR:
    png: bytes
    version: int
    ecc: str
    text_len: int
    encode_ms: float


def encode_png(text: str, ecc: str = "M", box_size: int = 4, border: int = 4,
               version: int | None = None) -> EncodedQR:
    t0 = time.perf_counter()
    qr = qrcode.QRCode(version=version, error_correction=ECC[ecc], box_size=box_size, border=border)
    qr.add_data(text, optimize=0)
    try:
        qr.make(fit=version is None)
    except DataOverflowError as exc:
        raise QrCapacityError(str(exc)) from exc
    except ValueError as exc:  # qrcode signals "needs version > 40" this way when fitting
        if "Invalid version" in str(exc):
            raise QrCapacityError(str(exc)) from exc
        raise
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    png = buf.getvalue()
    return EncodedQR(png=png, version=qr.version, ecc=ecc, text_len=len(text),
                     encode_ms=(time.perf_counter() - t0) * 1000)


def decode_image(gray: np.ndarray, decoder: str | None = None) -> str | None:
    text, _pts, _ = _det(decoder).detectAndDecode(gray)
    return text if text else None


def decode_png(png: bytes, decoder: str | None = None) -> tuple[str | None, float]:
    """Decode QR text from PNG *pixels*. Returns (text or None, decode_ms)."""
    t0 = time.perf_counter()
    arr = cv2.imdecode(np.frombuffer(png, np.uint8), cv2.IMREAD_GRAYSCALE)
    text = decode_image(arr, decoder) if arr is not None else None
    return text, (time.perf_counter() - t0) * 1000
