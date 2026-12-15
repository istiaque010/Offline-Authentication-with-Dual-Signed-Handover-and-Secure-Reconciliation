"""v0.3: executed FARE with a signed assurance floor equals decision replay, incl. key-compromise attempts."""
import pandas as pd
import pytest

from offline_delivery.config import deep_merge
from offline_delivery.data.scenario_generator import generate_mix
from offline_delivery.experiments.calibration_v3 import params_of
from offline_delivery.experiments.replay import Replayer, validate_replay
from offline_delivery.experiments.runner import _fare_cfg


@pytest.mark.parametrize("floor", ["none", "uv_available", "all"])
def test_executed_floor_equals_replay(make_world, cfg, floor):
    kc = deep_merge(cfg, {"scenarios": cfg["experiment_plan"]["v3"]["key_compromise_set"]["overrides"]})
    cases = generate_mix(cfg, 93, 80) + generate_mix(kc, 94, 80)
    sel = {"weights": [0.4, 0.5, 0.0, 0.1, 0.0], "step_up": 0.3, "defer": 0.45, "max_age_s": 14400,
           "assurance_floor": floor, "step_up_floor_krw": cfg["fare"]["policy"]["require_step_up_min_value_krw"]}
    w = make_world("PROPOSED", fare_override=_fare_cfg(cfg, sel), policy_max_age_s=sel["max_age_s"])
    rows = []
    for c in cases:
        r = w.run_case(c, probe=True)
        r.update({k: c[k] for k in ("value_krw", "split", "truth_unauthorized", "attack")})
        rows.append(r)
    df = pd.DataFrame(rows)
    assert (df["policy_assurance_floor"] == floor).all()
    assert validate_replay(df, Replayer(df, cfg).proposed(params_of(sel)))["mismatches"] == 0
    off = df[~df["online"] & (df["pre_decision"] == "PASS") & df["fare_level"].notna()]
    if floor == "all":
        assert not (off["fare_level"] == "STANDARD_AUTH").any()
    if floor == "uv_available":
        assert not ((off["fare_level"] == "STANDARD_AUTH") & off["has_uv"].astype(bool)).any()
