"""v0.2: executed B3F / calibrated-limit FARE equal decision replay; group commit semantics."""
import pandas as pd

from offline_delivery.actors.server import Server
from offline_delivery.data.scenario_generator import generate_mix
from offline_delivery.experiments import benchmarks as B
from offline_delivery.experiments.calibration import b3f_params
from offline_delivery.experiments.calibration_v2 import params_of
from offline_delivery.experiments.replay import Replayer, validate_replay
from offline_delivery.experiments.runner import _fare_cfg


def _run(make_world, cfg, system, prop, policy_age, cases):
    w = make_world(system, fare_override=_fare_cfg(cfg, prop), policy_max_age_s=policy_age)
    rows = []
    for c in cases:
        r = w.run_case(c, probe=True)
        r.update({k: c[k] for k in ("value_krw", "split", "truth_unauthorized", "truth_revoked_unknown_offline")})
        rows.append(r)
    return pd.DataFrame(rows)


def test_executed_b3f_equals_replay(make_world, cfg):
    cases = generate_mix(cfg, 91, 120)
    for rule in ("value_floor", "always"):
        p = b3f_params(cfg, 3 * 3600, rule)
        df = _run(make_world, cfg, "B3F", {"weights": list(p.weights), "step_up": p.step_up, "defer": p.defer}, p.max_age_s, cases)
        assert (df["system"] == "B3F").all()
        assert validate_replay(df, Replayer(df, cfg).proposed(p))["mismatches"] == 0
        if rule == "always":  # every offline FARE evaluation demands independent assurance
            lv = df[~df["online"] & (df["pre_decision"] == "PASS") & (df["reason"] != "STATUS_TOO_OLD")]["fare_level"]
            assert set(lv.dropna()) <= {"STEP_UP"}


def test_executed_fare_v02_with_interaction_and_calibrated_limit_equals_replay(make_world, cfg):
    sel = {"weights": [0.1, 0.3, 0.1, 0.1, 0.4], "step_up": 0.2, "defer": 0.45, "max_age_s": 7200,
           "step_up_floor_krw": cfg["fare"]["policy"]["require_step_up_min_value_krw"]}
    df = _run(make_world, cfg, "PROPOSED", sel, sel["max_age_s"], generate_mix(cfg, 92, 150))
    assert (df["policy_max_status_age_s"] == 7200).all()
    assert validate_replay(df, Replayer(df, cfg).proposed(params_of(sel)))["mismatches"] == 0


def test_group_commit_detects_duplicates_and_conflicts_within_one_batch(cfg, tmp_root):
    s = Server(tmp_root / "gc", synchronous="FULL")
    f = B.UploadFactory(s, cfg)
    p, q = f.package(), f.package()
    u1 = f.upload(p, p["t0"] + 3600)
    out = s.reconcile_batch([u1, u1, f.upload(p, p["t0"] + 3601), f.upload(q, q["t0"] + 3600, tamper=True)], 2_000_000,
                            B._profiles())
    assert [o["decision"] for o in out] == ["ACCEPTED", "ALREADY_PROCESSED", "DISPUTED", "REJECTED"]
    assert s.fulfillment_count(p["pkg"]) == 1 and s.fulfillment_count(q["pkg"]) == 0
    s.close()
