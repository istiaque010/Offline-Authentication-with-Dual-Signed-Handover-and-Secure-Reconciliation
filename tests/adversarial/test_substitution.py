import pytest

from offline_delivery.actors.runner import _clock


@pytest.mark.parametrize("system", ["B1", "B2", "B3", "PROPOSED"])
def test_cross_package_credential_rejected(make_world, fam, system):
    r = make_world(system).run_case(fam("S12")[0])
    assert (r["decision"], r["reason"]) == ("REJECTED", "PACKAGE_MISMATCH")


def test_wrong_courier_rejected(make_world, fam):
    """A different courier receives Alice's QR for a package he is not assigned."""
    w = make_world("PROPOSED")
    c = fam("S02")[0]
    w.provision_case(c)
    other = w.bob("CRR-OTHER")
    t = w.channel.deliver(w._alices[c["customer_id"]].present(w.profile, c["package_id"]), "bob:CRR-OTHER")
    r = other.begin(w.profile, c["package_id"], t, _clock(c["t_decision"]))
    assert (r["decision"], r["reason"]) == ("REJECTED", "NOT_ASSIGNED")


def test_dshr_substitution_rejected_at_sar(make_world, fam):
    """Swap the DSHR statement of one delivery into another delivery's upload."""
    from offline_delivery.constants import DOMAIN_UPLOAD
    from offline_delivery.crypto.canonical import decode_canonical
    from offline_delivery.protocol.messages import seal
    w = make_world("PROPOSED")
    c1, c2 = fam("S18", 2, seed=31)
    c1["courier_id"] = c2["courier_id"]
    c1["duplicate_uploads"] = c2["duplicate_uploads"] = 0
    w.run_case(c1)
    w.run_case(c2)
    bob = w._bobs[c1["courier_id"]]
    ups = dict(bob.pending_uploads())
    (e1, u1), (e2, u2) = list(ups.items())[:2]
    b1, b2 = decode_canonical(u1["b"]), decode_canonical(u2["b"])
    b1["record"] = b2["record"]
    forged = seal(bob.key, DOMAIN_UPLOAD, b1)
    out = w.server.reconcile(forged, c1["t_reconnect"], w.profiles)
    assert out["decision"] == "REJECTED" and out["reason"] in ("DSHR_INVALID", "HANDOVER_TIME_SKEW")
