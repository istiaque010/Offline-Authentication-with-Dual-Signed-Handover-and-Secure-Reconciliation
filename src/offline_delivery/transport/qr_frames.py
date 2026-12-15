"""Multi-frame QR protocol (documented in docs/PROTOCOL_MESSAGES.md).

A message text longer than ``max_frame_chars`` is split into frames:
    "ODF:" MSGID ":" INDEX ":" COUNT ":" CHUNK
MSGID = first 8 hex chars (upper case) of SHA-256 of the full message text, binding all
frames to one message and serving as the reassembly integrity check. All header
characters are in the QR alphanumeric set, so Base45 messages stay in alphanumeric mode.
Limits: COUNT <= max_frames; duplicates ignored if identical, rejected if conflicting.
Messages are never truncated: exceeding max_frames yields QR_PAYLOAD_TOO_LARGE.
"""
from __future__ import annotations

import hashlib

from ..constants import Reason
from .envelope import EnvelopeError

PREFIX = "ODF:"


def msg_id(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:8].upper()


def split(text: str, max_frame_chars: int, max_frames: int) -> list[str]:
    if len(text) <= max_frame_chars:
        return [text]
    header_len = len(PREFIX) + 8 + 1 + 2 + 1 + 2 + 1
    chunk = max_frame_chars - header_len
    if chunk <= 0:
        raise ValueError("max_frame_chars too small")
    parts = [text[i:i + chunk] for i in range(0, len(text), chunk)]
    if len(parts) > max_frames or len(parts) > 99:
        raise EnvelopeError(Reason.QR_PAYLOAD_TOO_LARGE, f"needs {len(parts)} frames > {max_frames}")
    mid = msg_id(text)
    return [f"{PREFIX}{mid}:{i:02d}:{len(parts):02d}:{p}" for i, p in enumerate(parts)]


class Reassembler:
    def __init__(self, max_frames: int):
        self.max_frames = max_frames
        self.mid: str | None = None
        self.count: int | None = None
        self.parts: dict[int, str] = {}

    def add(self, frame: str) -> str | None:
        """Add one decoded frame; returns the full text when complete."""
        if not frame.startswith(PREFIX):
            if self.parts:
                raise EnvelopeError(Reason.QR_FRAME_INVALID, "single-frame message during reassembly")
            return frame
        try:
            mid, idx, cnt, chunk = frame[len(PREFIX):].split(":", 3)
            idx, cnt = int(idx), int(cnt)
        except ValueError as exc:
            raise EnvelopeError(Reason.QR_FRAME_INVALID, "bad frame header") from exc
        if not 1 < cnt <= self.max_frames or not 0 <= idx < cnt:
            raise EnvelopeError(Reason.QR_FRAME_INVALID, "frame index/count out of range")
        if self.mid is None:
            self.mid, self.count = mid, cnt
        elif mid != self.mid or cnt != self.count:
            raise EnvelopeError(Reason.QR_FRAME_INVALID, "frame belongs to another message")
        if idx in self.parts and self.parts[idx] != chunk:
            raise EnvelopeError(Reason.QR_FRAME_INVALID, "conflicting duplicate frame")
        self.parts[idx] = chunk
        if len(self.parts) == self.count:
            text = "".join(self.parts[i] for i in range(self.count))
            if msg_id(text) != self.mid:
                raise EnvelopeError(Reason.QR_FRAME_INVALID, "reassembled message digest mismatch")
            return text
        return None

    def finish(self) -> str:
        raise EnvelopeError(Reason.QR_FRAMES_INCOMPLETE,
                            f"received {len(self.parts)}/{self.count} frames")
