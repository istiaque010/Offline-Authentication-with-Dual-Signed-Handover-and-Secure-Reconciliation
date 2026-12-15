import pytest


@pytest.mark.parametrize("system", ["B1", "B2", "B3", "PROPOSED"])
def test_conflicting_sessions_single_fulfillment(make_world, fam, system):
    r = make_world(system).run_case(fam("S20")[0])
    assert r["n_events"] == 2 and r["fulfillments"] == 1
    assert sorted(r["sar_decisions"].split("|")) == ["ACCEPTED", "DISPUTED"]


@pytest.mark.parametrize("system,expected", [("PROPOSED", "REJECTED"), ("B3", "REJECTED"), ("B2", "ACCEPTED"), ("B1", "ACCEPTED")])
def test_tampered_record(make_world, fam, system, expected):
    r = make_world(system).run_case(fam("S17")[0])
    assert r["sar_decisions"] == expected  # B1/B2: unsigned receipt -> tampering undetectable (limitation)


@pytest.mark.parametrize("system", ["PROPOSED", "B3"])
def test_missing_recipient_ack(make_world, fam, system):
    r = make_world(system).run_case(fam("S16")[0])
    assert r["handover_state"] == "HANDOVER_INCOMPLETE" and r["fulfillments"] == 0


def test_no_record_before_authorization(make_world, fam):
    w = make_world("PROPOSED")
    c = fam("S09")[0]
    w.run_case(c)
    with pytest.raises(RuntimeError):
        w._bobs[c["courier_id"]].on_handover(None)
