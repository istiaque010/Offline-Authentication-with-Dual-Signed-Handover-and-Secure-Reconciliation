import pytest

from offline_delivery.constants import Reason
from offline_delivery.crypto.canonical import decode_canonical, encode_canonical
from offline_delivery.crypto.keys import KeyPair
from offline_delivery.protocol.messages import ProtocolError
from offline_delivery.protocol.oac import open_oac


def _issue(make_world, fam):
    w = make_world("PROPOSED")
    c = fam("S02")[0]
    prov = w.provision_case(c)
    return w, c, prov["oac"]


def test_oac_roundtrip_and_bindings(make_world, fam):
    w, c, blob = _issue(make_world, fam)
    body = open_oac(w.server.public_key, blob)
    assert body["order_id"] == c["order_id"] and body["package_id"] == c["package_id"]
    assert body["perm"] == "RECEIVE_PACKAGE" and body["t_until"] > body["t_from"]
    assert len(body["policy"]["hash"]) == 32


def test_oac_altered_field_fails(make_world, fam):
    w, _, blob = _issue(make_world, fam)
    body = decode_canonical(blob["b"])
    body["value_krw"] += 1
    with pytest.raises(ProtocolError) as e:
        open_oac(w.server.public_key, {"b": encode_canonical(body), "s": blob["s"]})
    assert e.value.reason == Reason.BAD_ISSUER_SIGNATURE


def test_oac_wrong_issuer_fails(make_world, fam):
    w, _, blob = _issue(make_world, fam)
    with pytest.raises(ProtocolError) as e:
        open_oac(KeyPair.generate().public_bytes, blob)
    assert e.value.reason == Reason.BAD_ISSUER_SIGNATURE


def test_oac_contains_no_private_key_material(make_world, fam):
    w, c, blob = _issue(make_world, fam)
    sk = (w.root / "alice" / c["customer_id"] / "keys" / "ska.key").read_bytes()
    assert sk not in blob["b"] and sk not in blob["s"]


def test_malformed_blob(make_world, fam):
    w, _, blob = _issue(make_world, fam)
    for bad in ({"b": b"\xff"}, {"b": blob["b"][:-3], "s": blob["s"]}, "x", None):
        with pytest.raises(ProtocolError):
            open_oac(w.server.public_key, bad)
