import cbor2
import pytest

from offline_delivery.crypto.canonical import CanonicalEncodingError, decode_canonical, encode_canonical


def test_key_order_independent():
    assert encode_canonical({"b": 1, "a": [1, 2]}) == encode_canonical({"a": [1, 2], "b": 1})


def test_known_vector():
    # RFC 8949 deterministic: map keys sorted by encoded bytes, shortest ints
    assert encode_canonical({"b": 1, "a": [1, 2]}).hex() == "a26161820102616201"


def test_roundtrip_and_tuple_normalisation():
    obj = {"x": (1, b"\x00\xff", "s", None, True), "n": -5}
    assert decode_canonical(encode_canonical(obj)) == {"x": [1, b"\x00\xff", "s", None, True], "n": -5}


@pytest.mark.parametrize("bad", [1.5, {1: "x"}, {"s": {1, 2}}])
def test_disallowed_types(bad):
    with pytest.raises(CanonicalEncodingError):
        encode_canonical(bad)


def test_non_canonical_rejected():
    noncanon = cbor2.dumps({"b": 1, "a": 2})  # insertion order, not sorted
    assert noncanon != encode_canonical({"b": 1, "a": 2})
    with pytest.raises(CanonicalEncodingError):
        decode_canonical(noncanon)


def test_trailing_and_malformed_rejected():
    good = encode_canonical({"a": 1})
    for bad in (good + b"\x00", good[:-1], b"\xff\xff"):
        with pytest.raises(CanonicalEncodingError):
            decode_canonical(bad)


def test_non_shortest_integer_rejected():
    with pytest.raises(CanonicalEncodingError):
        decode_canonical(bytes.fromhex("1801"))  # 1 encoded with an extra length byte
