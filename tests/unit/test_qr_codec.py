import os

import pytest

from offline_delivery.constants import Reason
from offline_delivery.transport import envelope as env
from offline_delivery.transport.offline_channel import OfflineChannel, QrPort, QrSettings, Transfer
from offline_delivery.transport.qr_codec import decode_png, encode_png
from offline_delivery.transport.qr_frames import Reassembler, split


def test_base45_rfc9285_vectors():
    assert env.b45encode(b"AB") == "BB8"
    assert env.b45encode(b"Hello!!") == "%69 VD92EX0"
    assert env.b45encode(b"base-45") == "UJCLQE7W581"
    assert env.b45decode("QED8WEX0") == b"ietf!"
    with pytest.raises(ValueError):
        env.b45decode("GGW")  # triplet value > 65535


@pytest.mark.parametrize("n", [1, 2, 3, 100, 501])
def test_base45_roundtrip(n):
    d = os.urandom(n)
    assert env.b45decode(env.b45encode(d)) == d


@pytest.mark.parametrize("encoding", ["base45", "base64url"])
def test_png_pixel_roundtrip_exact_bytes(encoding):
    data = os.urandom(400)
    text = env.to_text(data, encoding)
    q = encode_png(text, "M")
    assert q.png[:8] == b"\x89PNG\r\n\x1a\n"
    out, _ = decode_png(q.png)
    assert env.from_text(out) == data


def test_envelope_checks():
    e = env.pack("OAC", {"x": 1})
    assert env.unpack(e, "OAC") == ("OAC", {"x": 1})
    with pytest.raises(env.EnvelopeError) as ex:
        env.unpack(e, "CHALLENGE")
    assert ex.value.reason == Reason.WRONG_MESSAGE_TYPE
    corrupted = bytearray(e)
    corrupted[-8] ^= 1
    with pytest.raises(env.EnvelopeError):
        env.unpack(bytes(corrupted))


def test_multiframe_reassembly_and_limits():
    text = "OD1+" + env.b45encode(os.urandom(1500))
    frames = split(text, 600, 8)
    assert len(frames) > 1
    r = Reassembler(8)
    out = None
    for f in reversed(frames):  # arrival order independent
        out = r.add(f) or out
    assert out == text
    with pytest.raises(env.EnvelopeError) as ex:
        split(text, 100, 3)
    assert ex.value.reason == Reason.QR_PAYLOAD_TOO_LARGE
    r2 = Reassembler(8)
    r2.add(frames[0])
    with pytest.raises(env.EnvelopeError) as ex:
        r2.finish()
    assert ex.value.reason == Reason.QR_FRAMES_INCOMPLETE
    r3 = Reassembler(8)
    r3.add(frames[0])
    with pytest.raises(env.EnvelopeError):
        r3.add(frames[0][:-1] + ("A" if frames[0][-1] != "A" else "B"))  # conflicting duplicate


def test_port_multiframe_over_png(tmp_root):
    s = QrSettings(mode="png", max_frame_chars=400, max_frames=8)
    a, b = QrPort("a", tmp_root / "a", s), QrPort("b", tmp_root / "b", s)
    ch = OfflineChannel({"b": tmp_root / "b" / "inbox"})
    payload = {"blob": os.urandom(700)}
    t = a.emit("OAC", payload)
    assert len(t.files) > 1
    assert b.receive(ch.deliver(t, "b"), "OAC") == payload
    with pytest.raises(env.EnvelopeError) as ex:
        b.receive(ch.deliver(a.emit("OAC", payload), "b", drop_frames={0}), "OAC")
    assert ex.value.reason == Reason.QR_FRAMES_INCOMPLETE


def test_invalid_png_fails_safely(tmp_root):
    b = QrPort("b", tmp_root / "b", QrSettings(mode="png"))
    bad = b.inbox / "garbage.png"
    bad.write_bytes(b"not a png")
    with pytest.raises(env.EnvelopeError) as ex:
        b.receive(Transfer("png", "OAC", files=[bad]), "OAC")
    assert ex.value.reason == Reason.QR_DECODE_FAILED


def test_actor_reads_only_own_inbox(tmp_root):
    a = QrPort("a", tmp_root / "a", QrSettings(mode="png"))
    b = QrPort("b", tmp_root / "b", QrSettings(mode="png"))
    t = a.emit("OAC", {"x": 1})  # file still in a's outbox
    with pytest.raises(PermissionError):
        b.receive(t, "OAC")


def test_oversized_message(tmp_root):
    a = QrPort("a", tmp_root / "a", QrSettings(mode="png", max_frame_chars=1000, max_frames=2))
    with pytest.raises(env.EnvelopeError) as ex:
        a.emit("OAC", {"x": os.urandom(4000)})
    assert ex.value.reason == Reason.QR_PAYLOAD_TOO_LARGE
