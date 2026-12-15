"""Known-answer test vectors. Keys derive from FIXED TEST SEEDS (never used at run time)."""
from __future__ import annotations

from ..constants import DOMAIN_AUTH, DOMAIN_OAC
from .canonical import encode_canonical
from .hashing import h_canonical
from .keys import KeyPair
from .signatures import sign_bytes

SERVER_SEED = bytes(range(32))
ALICE_SEED = bytes(range(32, 64))


def compute_vectors() -> dict:
    s, a = KeyPair.from_seed(SERVER_SEED), KeyPair.from_seed(ALICE_SEED)
    oac = {"v": 1, "oac_id": "OAC-TV", "order_id": "ORD-1001", "package_id": "PKG-1001", "pk_a": a.public_bytes,
           "pk_b": bytes(32), "perm": "RECEIVE_PACKAGE", "t_from": 0, "t_until": 172800, "value_krw": 1000000}
    oac_bytes = encode_canonical(oac)
    m = h_canonical(["AUTH-v1", bytes(16), bytes(range(16)), "ORD-1001", "PKG-1001", bytes(32)])
    return {"server_pk": s.public_bytes.hex(), "alice_pk": a.public_bytes.hex(),
            "oac_cbor_sha256": h_canonical(oac).hex(), "oac_cbor_len": len(oac_bytes),
            "oac_sig": sign_bytes(s, DOMAIN_OAC, oac_bytes).hex(), "auth_m": m.hex(),
            "auth_sig": sign_bytes(a, DOMAIN_AUTH, m).hex()}


VECTORS: dict = {}  # filled from docs/test_vectors.json by _load()


def _load() -> None:
    import json
    from pathlib import Path
    p = Path(__file__).resolve().parents[3] / "docs" / "test_vectors.json"
    if p.exists():
        VECTORS.update(json.loads(p.read_text(encoding="utf-8")))


_load()
