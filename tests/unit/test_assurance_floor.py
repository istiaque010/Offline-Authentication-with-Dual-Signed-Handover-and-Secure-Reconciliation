"""v0.3 signed assurance floor (D-35): scalar = vector, policy bytes, exact grid evaluation, calibration."""
import numpy as np
import pandas as pd
import pytest

from offline_delivery.config import deep_merge
from offline_delivery.constants import FareLevel
from offline_delivery.crypto.canonical import encode_canonical
from offline_delivery.experiments import calibration_v3 as cv3
from offline_delivery.experiments.calibration_v2 import GridEvaluator
from offline_delivery.experiments.replay import AUTH, DEF, ProposedParams, Replayer
from offline_delivery.protocol import fare
from offline_delivery.protocol.policy import policy_body



def _synthetic(n, seed):
    r = np.random.default_rng(seed)
    pre = r.choice(["PASS", "REJECTED", "DEFERRED"], n, p=[0.85, 0.1, 0.05])
    return pd.DataFrame({
        "pre_decision": pre, "status_age_s": r.integers(0, 40000, n), "online": r.random(n) < 0.1,
        "has_uv": r.random(n) < 0.6, "value_krw": r.lognormal(np.log(45000), 1.3, n).astype(int),
        "probe_sig_ok": r.random(n) < 0.8, "probe_uv": r.choice(["valid", "invalid", "unavailable"], n, p=[0.6, 0.2, 0.2]),
        "failed_attempts": r.integers(0, 4, n), "clock_unc_s": r.integers(0, 300, n),
        "truth_unauthorized": r.random(n) < 0.25, "truth_revoked_unknown_offline": r.random(n) < 0.1, "split": "train"})

FLOORS = ("none", "uv_available", "all")


def _pol(cfg, floor):
    return policy_body(deep_merge(cfg["fare"], {"policy": {"assurance_floor": floor}}), "P", 1)


def test_policy_body_unchanged_without_floor(cfg):
    assert "assurance_floor" not in _pol(cfg, "none")
    assert encode_canonical(_pol(cfg, "none")) == encode_canonical(policy_body(cfg["fare"], "P", 1))
    assert _pol(cfg, "uv_available")["assurance_floor"] == "uv_available"


@pytest.mark.parametrize("floor", FLOORS)
def test_scalar_and_vector_agree_with_floor(cfg, floor):
    pol = _pol(cfg, floor)
    r = np.random.default_rng(7)
    n = cfg["fare"]["normalization"]
    rows = [(int(r.integers(0, 30000)), int(r.lognormal(np.log(45000), 1.3)), bool(r.random() < 0.6),
             int(r.integers(0, 4)), int(r.integers(0, 300))) for _ in range(400)]
    scal = [fare.evaluate(fare.FareInputs(a, v, "uv" if u else "software", f, c, u), pol).level for a, v, u, f, c in rows]
    A = np.array(rows, float)
    X = fare.normalize_vec(A[:, 0], A[:, 1], np.where(A[:, 2] > 0, n["device_risk"]["uv"], n["device_risk"]["software"]),
                           A[:, 3], A[:, 4], pol["max_status_age_s"], n["value_krw"]["low"], n["value_krw"]["high"],
                           n["context"]["failed_attempts_cap"], pol["max_clock_skew_s"])
    w = [pol["fare"]["weights_pm"].get(k, 0) / 1000 for k in fare.FEATURES]
    vec = fare.level_vec(fare.risk_vec(X, w), pol["fare"]["step_up_pm"] / 1000, pol["fare"]["defer_pm"] / 1000, A[:, 1],
                         pol["require_step_up_min_value_krw"], A[:, 2] > 0, floor)
    code = {FareLevel.STANDARD: 0, FareLevel.STEP_UP: 1, FareLevel.DEFER: 2}
    assert [code[x] for x in scal] == list(vec)
    if floor == "all":
        assert 0 not in set(vec)
    if floor == "uv_available":
        assert not ((vec == 0) & (A[:, 2] > 0)).any()


def test_unknown_floor_rejected():
    with pytest.raises(ValueError):
        fare.floor_applies("sometimes", True)


@pytest.mark.parametrize("floor", FLOORS)
def test_grid_evaluator_with_floor_equals_replay(cfg, floor):
    df = _synthetic(2500, 11)
    th = cfg["experiment_plan"]["calibration"]["threshold_grid"]
    groups = {"all": np.ones(len(df), bool), "unauth": df["truth_unauthorized"].to_numpy()}
    ev = GridEvaluator(df, cfg, th, groups, 500000, True, floor)
    rp = Replayer(df, cfg)
    rng = np.random.default_rng(2)
    for _ in range(4):
        w = tuple(rng.dirichlet(np.ones(4))) + (0.0,)
        age = int(rng.choice([1800, 14400]))
        C = ev.counts(w, age)
        for i in range(0, len(th), 4):
            for j in range(i, len(th), 5):
                dec = rp.proposed(ProposedParams(w, th[i], th[j], age, 500000, True, floor))
                for g, gw in groups.items():
                    gw = np.asarray(gw, float)
                    assert C[g][0][i, j] == pytest.approx(((dec == AUTH) * gw).sum())
                    assert C[g][1][i, j] == pytest.approx(((dec == DEF) * gw).sum())


def test_v3_calibration_respects_three_constraints_and_never_reads_test(cfg):
    def kc(seed):
        d = _synthetic(3000, seed)
        return d.assign(attack=np.where(d["truth_unauthorized"], "compromise", "none"))
    half = lambda d, s: (d.iloc[: len(d) // 2] if s == "train" else d.iloc[len(d) // 2:]).assign(split=s)
    sets = {k: {s: half(kc(seed), s) for s in ("train", "validation")} for k, seed in (("mix", 21), ("rev", 22), ("kc", 23))}
    grid = [(0.25, 0.25, 0.25, 0.25, 0.0), (1.0, 0.0, 0.0, 0.0, 0.0), (0.0, 0.0, 1.0, 0.0, 0.0)]
    res = cv3.calibrate_proposed_v3(sets, cfg, [(0.4, 0.6, 0.5)], weight_grid=grid, ages=[3600, 28800])
    sel = res[cv3.cell(0.4, 0.6, 0.5)]
    if sel["feasible"]:
        assert sel["assurance_floor"] in FLOORS
        assert sel["val_UAR_bound"] <= 0.4 + 1e-12 and sel["val_EXP_bound"] <= 0.6 + 1e-12 and sel["val_KC_bound"] <= 0.5 + 1e-12
        dec = Replayer(sets["kc"]["validation"], cfg).proposed(cv3.params_of(sel))
        assert cv3.rates(dec, sets["kc"]["validation"], "kc")["KC"] == pytest.approx(sel["val_KC"])
    bad = dict(sets, kc={"train": sets["kc"]["train"].assign(split="test"), "validation": sets["kc"]["validation"]})
    with pytest.raises(RuntimeError):
        cv3.calibrate_proposed_v3(bad, cfg, [(0.4, 0.6, 0.5)], weight_grid=grid, ages=[3600])
