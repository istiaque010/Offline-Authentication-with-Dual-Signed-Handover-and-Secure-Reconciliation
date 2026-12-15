from offline_delivery.crypto.keys import KeyPair
from offline_delivery.protocol import dshr


def _rec():
    a, b = KeyPair.generate(), KeyPair.generate()
    st = dshr.statement("O", "P", b"s" * 16, b"h" * 32, 100, a.public_bytes, b.public_bytes)
    return st, {"stmt": st, "sig_da": dshr.sign_statement(a, st), "sig_db": dshr.sign_statement(b, st)}


def test_dual_signature_valid():
    assert dshr.verify_dshr(_rec()[1])


def test_missing_or_swapped_signatures_fail():
    _, r = _rec()
    assert not dshr.verify_dshr(dict(r, sig_da=None))
    assert not dshr.verify_dshr(dict(r, sig_da=r["sig_db"], sig_db=r["sig_da"]))


def test_any_field_tamper_fails():
    st, r = _rec()
    for k, v in (("t_i", 99), ("package_id", "Q"), ("sid", b"t" * 16), ("h_auth", b"g" * 32), ("meaning", "x")):
        assert not dshr.verify_dshr(dict(r, stmt=dict(st, **{k: v})))


def test_event_id_depends_on_session():
    pk = KeyPair.generate().public_bytes
    assert dshr.event_id("O", "P", b"1" * 16, pk) != dshr.event_id("O", "P", b"2" * 16, pk)
    assert dshr.event_id("O", "P", b"1" * 16, pk) == dshr.event_id("O", "P", b"1" * 16, pk)
