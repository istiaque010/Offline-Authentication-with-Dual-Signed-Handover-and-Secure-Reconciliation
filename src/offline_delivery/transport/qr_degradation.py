"""Seeded software image degradations applied to real QR PNGs.

These are software image experiments, NOT camera / distance / lighting experiments.
"""
from __future__ import annotations

import cv2
import numpy as np


def load_gray(png: bytes) -> np.ndarray:
    return cv2.imdecode(np.frombuffer(png, np.uint8), cv2.IMREAD_GRAYSCALE)


def degrade(png: bytes, kind: str, level: float, seed: int) -> np.ndarray:
    img = load_gray(png)
    rng = np.random.default_rng(seed)
    if kind == "none" or level == 0:
        return img
    if kind == "blur":  # Gaussian sigma in pixels
        return cv2.GaussianBlur(img, (0, 0), sigmaX=float(level))
    if kind == "noise":  # additive Gaussian noise, std in gray levels
        noisy = img.astype(np.float32) + rng.normal(0, level, img.shape)
        return np.clip(noisy, 0, 255).astype(np.uint8)
    if kind == "rotation":  # degrees
        h, w = img.shape
        pad = cv2.copyMakeBorder(img, h // 4, h // 4, w // 4, w // 4, cv2.BORDER_CONSTANT, value=255)
        ph, pw = pad.shape
        m = cv2.getRotationMatrix2D((pw / 2, ph / 2), float(level), 1.0)
        return cv2.warpAffine(pad, m, (pw, ph), borderValue=255)
    if kind == "scale":  # downscale factor in (0,1]
        h, w = img.shape
        small = cv2.resize(img, (max(1, int(w * level)), max(1, int(h * level))), interpolation=cv2.INTER_AREA)
        return small
    if kind == "jpeg":  # JPEG quality 1..100 (lower = worse)
        ok, enc = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, int(level)])
        return cv2.imdecode(enc, cv2.IMREAD_GRAYSCALE)
    raise ValueError(kind)
