"""End-to-end delivery over REAL QR PNG images decoded from pixels."""
import pytest


@pytest.mark.parametrize("system", ["B1", "B2", "B3", "PROPOSED"])
def test_s02_end_to_end_png(make_world, fam, system):
    w = make_world(system, mode="png")
    c = fam("S02")[0]
    r = w.run_case(c)
    assert r["transport"] == "png"
    assert r["decision"] == "AUTHORIZED" and r["handover_state"] == "COMPLETE"
    assert r["sar_decisions"] == "ACCEPTED" and r["fulfillments"] == 1
    qm = w.qr_measurements()
    enc = [m for m in qm if m["direction"] == "encode"]
    dec = [m for m in qm if m["direction"] == "decode"]
    assert enc and all(m["png_bytes"] > 0 for m in enc)
    assert dec and all(m["success"] for m in dec)
    assert len(dec) == len(enc)  # every emitted image was decoded from pixels by its receiver


def test_png_and_bypass_decisions_agree(make_world, fam, cfg):
    from offline_delivery.data.scenario_generator import generate_families
    cases = generate_families(cfg, 21, 1)
    wp, wb = make_world("PROPOSED", mode="png"), make_world("PROPOSED", mode="bypass")
    for c in cases:
        a, b = wp.run_case(c), wb.run_case(c)
        assert (a["decision"], a["reason"], a["sar_decisions"]) == (b["decision"], b["reason"], b["sar_decisions"]), c["family"]


def test_duplicate_reconciliation_negative(make_world, fam):
    w = make_world("PROPOSED")
    r = w.run_case(fam("S19")[0])
    d = r["sar_decisions"].split("|")
    assert d[0] == "ACCEPTED" and set(d[1:]) == {"ALREADY_PROCESSED"} and r["fulfillments"] == 1
