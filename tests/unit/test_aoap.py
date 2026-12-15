from offline_delivery.crypto.keys import KeyPair
from offline_delivery.protocol import aoap


def test_challenge_unique_and_binding():
    b = KeyPair.generate().public_bytes
    c1, c2 = aoap.new_challenge("O", "P", b, 0, "STANDARD"), aoap.new_challenge("O", "P", b, 0, "STANDARD")
    assert c1["sid"] != c2["sid"] and c1["rb"] != c2["rb"] and len(c1["sid"]) == 16
    a = KeyPair.generate()
    s = aoap.sign_challenge(a, c1)
    assert aoap.verify_response(a.public_bytes, c1, s)
    assert not aoap.verify_response(a.public_bytes, c2, s)                        # other session
    assert not aoap.verify_response(a.public_bytes, dict(c1, package_id="X"), s)  # substituted package
    assert not aoap.verify_response(KeyPair.generate().public_bytes, c1, s)      # impersonation


def test_uv_signature_requires_independent_key():
    a, u = KeyPair.generate(), KeyPair.generate()
    c = aoap.new_challenge("O", "P", bytes(32), 0, "UV")
    assert aoap.verify_uv(u.public_bytes, c, aoap.sign_challenge_uv(u, c))
    assert not aoap.verify_uv(u.public_bytes, c, aoap.sign_challenge_uv(a, c))  # same compromised key is not UV
    assert not aoap.verify_uv(u.public_bytes, c, aoap.sign_challenge(u, c))     # wrong domain
    assert not aoap.verify_uv(None, c, b"x" * 64)
