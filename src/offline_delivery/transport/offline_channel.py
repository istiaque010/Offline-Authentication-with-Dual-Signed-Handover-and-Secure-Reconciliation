"""Offline transport.

* ``QrPort`` belongs to one actor. ``emit`` renders a protocol message to QR PNG file(s)
  in the actor's outbox; ``receive`` decodes PNG *pixels* from the actor's inbox.
* ``OfflineChannel`` is orchestrator-controlled and only moves opaque files between
  outbox and inbox directories (it can also drop / duplicate / reorder for experiments).
* mode="bypass" passes envelope bytes directly. It is a separately labelled transport for
  protocol microbenchmarks and large decision experiments; it is never reported as QR.
"""
from __future__ import annotations

import itertools
import secrets
import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..constants import Reason
from . import envelope as env
from .qr_codec import QrCapacityError, decode_png, encode_png
from .qr_frames import Reassembler, split

_counter = itertools.count()


@dataclass
class Transfer:
    """What physically crosses the offline channel: PNG files or (bypass) raw bytes."""

    mode: str
    message_type: str
    files: list[Path] = field(default_factory=list)
    raw: bytes | None = None


@dataclass
class QrSettings:
    mode: str = "png"            # "png" | "bypass"
    ecc: str = "M"
    encoding: str = "base45"
    box_size: int = 4
    border: int = 4
    max_frame_chars: int = 1000
    max_frames: int = 8
    keep_png: bool = True
    decoder: str = "aruco"

    @classmethod
    def from_cfg(cls, q: dict, mode: str | None = None) -> "QrSettings":
        return cls(mode=mode or q.get("mode", "png"), ecc=q["ecc"], encoding=q["encoding"],
                   box_size=q["box_size"], border=q["border"], max_frame_chars=q["max_frame_chars"],
                   max_frames=q["max_frames"], keep_png=q.get("keep_png", True),
                   decoder=q.get("decoder", "aruco"))


class QrPort:
    def __init__(self, actor_name: str, home: Path, settings: QrSettings):
        self.actor = actor_name
        self.settings = settings
        self.outbox = Path(home) / "outbox"
        self.inbox = Path(home) / "inbox"
        self.outbox.mkdir(parents=True, exist_ok=True)
        self.inbox.mkdir(parents=True, exist_ok=True)
        self.measurements: list[dict[str, Any]] = []

    def emit(self, message_type: str, payload: dict[str, Any]) -> Transfer:
        env_bytes = env.pack(message_type, payload)
        if self.settings.mode == "bypass":
            return Transfer("bypass", message_type, raw=env_bytes)
        text = env.to_text(env_bytes, self.settings.encoding)
        frames = split(text, self.settings.max_frame_chars, self.settings.max_frames)
        files = []
        for i, fr in enumerate(frames):
            try:
                q = encode_png(fr, self.settings.ecc, self.settings.box_size, self.settings.border)
            except QrCapacityError as exc:
                raise env.EnvelopeError(Reason.QR_PAYLOAD_TOO_LARGE, str(exc)) from exc
            path = self.outbox / f"{next(_counter):08d}{secrets.token_hex(4)}_{message_type}_{i}.png"
            path.write_bytes(q.png)
            files.append(path)
            self.measurements.append({
                "actor": self.actor, "direction": "encode", "message_type": message_type,
                "envelope_bytes": len(env_bytes), "text_chars": len(text), "frame_chars": len(fr),
                "frames": len(frames), "frame_index": i, "png_bytes": len(q.png), "qr_version": q.version,
                "ecc": q.ecc, "encoding": self.settings.encoding, "encode_ms": q.encode_ms, "ts": time.perf_counter(),
            })
        return Transfer("png", message_type, files=files)

    def receive(self, transfer: Transfer, expected_type: str) -> dict[str, Any]:
        """Decode a transfer that the channel placed in this actor's inbox."""
        if transfer.mode == "bypass":
            _, payload = env.unpack(transfer.raw, expected_type)
            return payload
        if not transfer.files:
            raise env.EnvelopeError(Reason.QR_FRAMES_INCOMPLETE, "no frames received")
        ra = Reassembler(self.settings.max_frames)
        text = None
        for path in transfer.files:
            if Path(path).parent.resolve() != self.inbox.resolve():
                raise PermissionError("actor may only read its own inbox")
            png = Path(path).read_bytes()
            frame, dec_ms = decode_png(png, self.settings.decoder)
            self.measurements.append({"actor": self.actor, "direction": "decode", "message_type": expected_type,
                                      "png_bytes": len(png), "decode_ms": dec_ms, "success": frame is not None,
                                      "ts": time.perf_counter()})
            if frame is None:
                raise env.EnvelopeError(Reason.QR_DECODE_FAILED, path.name)
            text = ra.add(frame)
        if text is None:
            ra.finish()
        env_bytes = env.from_text(text)
        _, payload = env.unpack(env_bytes, expected_type)
        if not self.settings.keep_png:
            for p in transfer.files:
                Path(p).unlink(missing_ok=True)
        return payload


class OfflineChannel:
    """Orchestrator-side mover of opaque transfers between actor directories."""

    def __init__(self, inboxes: dict[str, Path] | None = None):
        self.inboxes = dict(inboxes or {})
        self.log: list[dict[str, Any]] = []

    def register(self, actor: str, inbox: Path) -> None:
        self.inboxes[actor] = Path(inbox)

    def deliver(self, transfer: Transfer, to_actor: str, drop_frames: set[int] | None = None) -> Transfer:
        self.log.append({"to": to_actor, "type": transfer.message_type, "mode": transfer.mode})
        if transfer.mode == "bypass":
            return transfer
        out = []
        for i, f in enumerate(transfer.files):
            if drop_frames and i in drop_frames:
                continue
            dest = self.inboxes[to_actor] / Path(f).name
            shutil.copyfile(f, dest)
            out.append(dest)
        return Transfer("png", transfer.message_type, files=out)
