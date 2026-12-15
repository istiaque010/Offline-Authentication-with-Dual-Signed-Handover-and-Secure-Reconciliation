"""Limitations are reported honestly: stolen software keys and live relays can succeed."""


def test_compromised_key_without_uv_succeeds_under_standard_auth(make_world, fam):
    w = make_world("B2")
    r = w.run_case(fam("S13")[0])
    assert r["decision"] == "AUTHORIZED"  # possession of skA is indistinguishable from Alice


def test_step_up_blocks_compromise_when_uv_key_not_stolen(make_world, fam):
    w = make_world("PROPOSED")
    c = fam("S13")[0]
    c.update(value_krw=1_500_000, value_band="high", device_class="uv", uv_compromised=False,
             customer_id="CUS-STEPUP-" + c["case_id"])
    r = w.run_case(c)
    assert r["fare_level"] == "STEP_UP"
    # Algorithm 1: required independent evidence cannot be obtained -> DEFER (never AUTHORIZE)
    assert (r["decision"], r["reason"]) == ("DEFERRED", "STEP_UP_UNAVAILABLE")


def test_step_up_fails_open_if_uv_key_also_stolen(make_world, fam):
    w = make_world("PROPOSED")
    c = fam("S13")[0]
    c.update(value_krw=1_500_000, value_band="high", device_class="uv", uv_compromised=True,
             customer_id="CUS-STOLENUV-" + c["case_id"])
    assert w.run_case(c)["decision"] == "AUTHORIZED"


def test_relay_succeeds_documented(make_world, fam):
    for s in ("B2", "PROPOSED"):
        r = make_world(s, mode="png").run_case(fam("S14")[0])
        assert r["decision"] == "AUTHORIZED"
