"""The vectorised v0.2 calibration engine must equal decision replay exactly."""
import numpy as np
import pandas as pd
import pytest

from offline_delivery.experiments import calibration_v2 as cv2
from offline_delivery.experiments.replay import AUTH, DEF, ProposedParams, Replayer


def _synthetic(n=3000, seed=0):
    r = np.random.default_rng(seed)
    pre = r.choice(["PASS", "REJECTED", "DEFERRED"], n, p=[0.85, 0.1, 0.05])
    return pd.DataFrame({
        "pre_decision": pre, "status_age_s": r.integers(0, 40000, n), "online": r.random(n) < 0.1,
        "has_uv": r.random(n) < 0.6, "value_krw": r.lognormal(np.log(45000), 1.3, n).astype(int),
        "probe_sig_ok": r.random(n) < 0.8, "probe_uv": r.choice(["valid", "invalid", "unavailable"], n, p=[0.6, 0.2, 0.2]),
        "failed_attempts": r.integers(0, 4, n), "clock_unc_s": r.integers(0, 300, n),
        "truth_unauthorized": r.random(n) < 0.25, "truth_revoked_unknown_offline": r.random(n) < 0.1, "split": "train"})


@pytest.mark.parametrize("step_up_enabled", [True, False])
def test_grid_evaluator_equals_replay(cfg, step_up_enabled):
    df = _synthetic()
    th = cfg["experiment_plan"]["calibration"]["threshold_grid"]
    groups = {"all": np.ones(len(df), bool), "unauth": df["truth_unauthorized"].to_numpy(), "val": df["value_krw"].to_numpy(float)}
    ev = cv2.GridEvaluator(df, cfg, th, groups, 500000, step_up_enabled)
    rp = Replayer(df, cfg)
    rng = np.random.default_rng(1)
    for _ in range(6):
        w = tuple(rng.dirichlet(np.ones(5)))
        age = int(rng.choice([1800, 7200, 28800]))
        C = ev.counts(w, age)
        for i in range(0, len(th), 3):
            for j in range(i, len(th), 4):
                dec = rp.proposed(ProposedParams(w, th[i], th[j], age, 500000, step_up_enabled))
                for g, gw in groups.items():
                    gw = np.asarray(gw, float)
                    assert C[g][0][i, j] == pytest.approx(((dec == AUTH) * gw).sum())
                    assert C[g][1][i, j] == pytest.approx(((dec == DEF) * gw).sum())


def test_calibration_respects_both_constraints_and_never_reads_test(cfg):
    df = _synthetic(4000, 3)
    rev = _synthetic(4000, 4)
    half = lambda d, s: d.iloc[: len(d) // 2].assign(split=s) if s == "train" else d.iloc[len(d) // 2:].assign(split=s)
    grid = [(0.2, 0.2, 0.2, 0.2, 0.2), (0.0, 0.5, 0.0, 0.0, 0.5), (1.0, 0.0, 0.0, 0.0, 0.0)]
    res = cv2.calibrate_proposed_v2(half(df, "train"), half(df, "validation"), half(rev, "train"), half(rev, "validation"),
                                    cfg, [(0.3, 0.5)], weight_grid=grid, ages=[3600, 28800])
    sel = res["0.3|0.5"]
    if sel["feasible"]:
        assert sel["bound"] == "wilson_upper_95"
        assert sel["val_UAR"] <= sel["val_UAR_bound"] <= 0.3 + 1e-12 and sel["val_EXP"] <= sel["val_EXP_bound"] <= 0.5 + 1e-12
    with pytest.raises(RuntimeError):
        cv2.calibrate_proposed_v2(df.assign(split="test"), half(df, "validation"), half(rev, "train"), half(rev, "validation"),
                                  cfg, [(0.3, 0.5)], weight_grid=grid, ages=[3600])


def test_upper_bound_is_one_sided_95_wilson():
    from offline_delivery.experiments.metrics import wilson
    for k, n in ((0, 50), (3, 120), (40, 400), (200, 200)):
        assert float(cv2.upper_bound(k, n, "wilson_upper_95")) == pytest.approx(wilson(k, n, 0.90)[2])
        assert float(cv2.upper_bound(k, n, "point")) == pytest.approx(k / n)
