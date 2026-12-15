import pytest


@pytest.mark.parametrize("system", ["B1", "B2", "B3", "PROPOSED"])
def test_forged_oac_rejected(make_world, fam, system):
    r = make_world(system).run_case(fam("S09")[0])
    assert (r["decision"], r["reason"]) == ("REJECTED", "BAD_ISSUER_SIGNATURE")


@pytest.mark.parametrize("system", ["B2", "B3", "PROPOSED"])
def test_impersonation_and_replay_never_authorized(make_world, fam, system):
    w = make_world(system)
    for f in ("S10", "S11"):
        for c in fam(f, 3, seed=40 + int(f[1:])):
            assert w.run_case(c)["decision"] != "AUTHORIZED"


def test_b1_bearer_token_accepts_impersonation_documented_limitation(make_world, fam):
    assert make_world("B1").run_case(fam("S10")[0])["decision"] == "AUTHORIZED"


def test_replayed_response_reason(make_world, fam):
    r = make_world("B2").run_case(fam("S11")[0])
    assert r["reason"] in ("SESSION_MISMATCH", "SESSION_REPLAYED")


def test_expired_credential_and_missing_clock(make_world, fam):
    w = make_world("PROPOSED")
    c = fam("S02")[0]
    c.update(t_decision=c["t_order"] + 172800 + 3600)  # beyond OAC validity
    r = w.run_case(c)
    assert (r["decision"], r["reason"]) == ("REJECTED", "CREDENTIAL_EXPIRED")
    c2 = fam("S02", seed=6)[0]
    c2["trusted_clock"] = False
    r2 = w.run_case(c2)
    assert (r2["decision"], r2["reason"]) == ("DEFERRED", "TRUSTED_TIME_UNAVAILABLE")


def test_stale_and_expired_rejects_not_defers(make_world, fam):
    """Documented resolution of Algorithm 1 vs spec ordering (DECISIONS D-03)."""
    w = make_world("PROPOSED")
    c = fam("S07")[0]
    c.update(t_decision=c["t_order"] + 172800 + 60)
    assert w.run_case(c)["reason"] == "CREDENTIAL_EXPIRED"


def test_future_dated_snapshot_and_rollback(make_world, fam):
    w = make_world("PROPOSED")
    c = fam("S02")[0]
    c["t_status"] = c["t_decision"] + 3600  # snapshot claims to be from the future
    assert w.run_case(c)["reason"] == "STATUS_FUTURE_DATED"
    c2 = fam("S02", seed=8)[0]
    w.provision_case(c2)
    bob = w._bobs[c2["courier_id"]]
    old = w.server.snapshot(c2["package_id"], c2["t_status"] - 7200)  # validly signed but newer seq...
    newer = w.server.snapshot(c2["package_id"], c2["t_status"])
    assert bob.update_status(newer) == "OK"
    assert bob.update_status(old) == "STATUS_ROLLBACK"               # replaying an older sequence


def test_missing_status_defers(make_world, fam):
    w = make_world("PROPOSED")
    c = fam("S02")[0]
    w.provision_case(c)
    w._bobs[c["courier_id"]].drop_status(c["package_id"])
    from offline_delivery.actors.runner import _clock
    alice = w._alices[c["customer_id"]]
    bob = w._bobs[c["courier_id"]]
    t = w.channel.deliver(alice.present(w.profile, c["package_id"]), f"bob:{c['courier_id']}")
    r = bob.begin(w.profile, c["package_id"], t, _clock(c["t_decision"]))
    assert (r["decision"], r["reason"]) == ("DEFERRED", "STATUS_UNAVAILABLE")
