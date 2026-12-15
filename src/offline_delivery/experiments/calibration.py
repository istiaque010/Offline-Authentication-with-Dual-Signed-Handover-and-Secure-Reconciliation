"""Calibration of FARE and B3 on TRAIN / VALIDATION splits only.

Pre-registered objective (config/experiment_plan.yaml): maximise LDSR subject to
UAR <= tau on offline attempts; ties -> lower UAR, then lower deferral.
FARE: simplex weight grid (step 0.1) x threshold pairs; keep the top-k weight vectors on
TRAIN, select the final (weights, thresholds) on VALIDATION.
B3: fixed status-age limit grid, selected on VALIDATION.
The TEST split is never read here (enforced by ``assert_no_test``).
"""
from __future__ import annotations

import itertools

import numpy as np
import pandas as pd

from ..protocol import fare
from .replay import AUTH, DEF, ProposedParams, Replayer


def assert_no_test(df: pd.DataFrame) -> None:
    if (df["split"] == "test").any():
        raise RuntimeError("calibration must not see test-split cases")


def simplex(step: float) -> list[tuple[float, ...]]:
    k = int(round(1 / step))
    return [tuple(round(x * step, 10) for x in c) for c in itertools.product(range(k + 1), repeat=4) if sum(c) == k]


def _score(dec, unauth, legit):
    a = dec == AUTH
    return a[unauth].mean(), a[legit].mean(), (dec == DEF).mean()


def _better(cand, best):
    if best is None:
        return True
    return (cand[1], -cand[0], -cand[2]) > (best[1], -best[0], -best[2])


def calibrate_proposed(df_train: pd.DataFrame, df_val: pd.DataFrame, cfg: dict, tau: float,
                       weight_grid: list[tuple] | None = None, step_up_enabled: bool = True,
                       max_age_s: int | None = None) -> dict:
    assert_no_test(df_train)
    assert_no_test(df_val)
    plan = cfg["experiment_plan"]["calibration"]
    grid = weight_grid or simplex(plan["weight_grid_step"])
    th = plan["threshold_grid"]
    pairs = [(a, b) for a in th for b in th if a <= b]
    max_age = max_age_s or cfg["fare"]["policy"]["max_status_age_s"]
    floor = cfg["fare"]["policy"].get("require_step_up_min_value_krw", 0)

    def run(df, weights_list, pairs_list):
        rp = Replayer(df, cfg)
        off = ~df["online"].to_numpy(bool)
        un = df["truth_unauthorized"].to_numpy(bool)
        u, l = un & off, ~un & off
        X = rp.X(max_age)
        res = []
        for w in weights_list:
            r = X @ fare.pad_weights(w)
            best = None
            for su, de in pairs_list:
                p = ProposedParams(w, su, de, max_age, floor, step_up_enabled)
                dec = rp.proposed(p, r)
                sc = _score(dec[off], u[off], l[off])
                if sc[0] <= tau + 1e-12 and _better(sc, best and best[0]):
                    best = (sc, (su, de))
            res.append((w, best))
        return res

    train = run(df_train, grid, pairs)
    feas = [(w, b) for w, b in train if b is not None]
    feas.sort(key=lambda t: (t[1][0][1], -t[1][0][0]), reverse=True)
    top = [w for w, _ in feas[: plan["top_k_weight_vectors"]]]
    if not top:
        return {"feasible": False, "tau": tau}
    val = run(df_val, top, pairs)
    chosen = None
    for w, b in val:
        if b is not None and (chosen is None or _better(b[0], chosen[1][0])):
            chosen = (w, b)
    if chosen is None:
        return {"feasible": False, "tau": tau}
    w, (sc, (su, de)) = chosen
    return {"feasible": True, "tau": tau, "weights": list(w), "step_up": su, "defer": de, "max_age_s": max_age,
            "step_up_floor_krw": floor, "step_up_enabled": step_up_enabled,
            "val_UAR": sc[0], "val_LDSR": sc[1], "val_deferral": sc[2],
            "train_top_k": [list(x) for x in top]}


def b3_grid_s(cfg: dict) -> list[int]:
    return [m * 60 for m in range(0, 24 * 60 + 1, 15)]


def calibrate_b3(df_val: pd.DataFrame, cfg: dict, tau: float) -> dict:
    assert_no_test(df_val)
    rp = Replayer(df_val, cfg)
    off = ~df_val["online"].to_numpy(bool)
    un = df_val["truth_unauthorized"].to_numpy(bool)
    best = None
    for s in b3_grid_s(cfg):
        sc = _score(rp.baseline(True, s)[off], (un & off)[off], (~un & off)[off])
        if sc[0] <= tau + 1e-12 and _better(sc, best and best[0]):
            best = (sc, s)
    if best is None:
        return {"feasible": False, "tau": tau}
    return {"feasible": True, "tau": tau, "max_age_s": best[1], "val_UAR": best[0][0], "val_LDSR": best[0][1],
            "val_deferral": best[0][2]}


B3F_RULES = ("value_floor", "always")


def b3f_grid(cfg: dict) -> list[tuple[int, str]]:
    return [(a, r) for r in B3F_RULES for a in b3_grid_s(cfg)]


def b3f_params(cfg: dict, age_s: int, rule: str = "value_floor") -> ProposedParams:
    """B3F comparator family (non-adaptive): fixed status-age limit + a FIXED step-up rule
    using the same simulated independent assurance as PROPOSED:
      value_floor - step-up only for the signed high-value floor (same rule as PROPOSED)
      always      - step-up for every offline delivery
    No risk score is used (score thresholds are unreachable or trivially met)."""
    step_up = 0.0 if rule == "always" else 1.01
    return ProposedParams((1.0, 0.0, 0.0, 0.0), step_up, 1.01, max(1, age_s),
                          cfg["fare"]["policy"].get("require_step_up_min_value_krw", 0))


def calibrate_b3f(df_val: pd.DataFrame, cfg: dict, tau: float) -> dict:
    assert_no_test(df_val)
    rp = Replayer(df_val, cfg)
    off = ~df_val["online"].to_numpy(bool)
    un = df_val["truth_unauthorized"].to_numpy(bool)
    best = None
    for a, rule in b3f_grid(cfg):
        sc = _score(rp.proposed(b3f_params(cfg, a, rule))[off], (un & off)[off], (~un & off)[off])
        if sc[0] <= tau + 1e-12 and _better(sc, best and best[0]):
            best = (sc, (a, rule))
    if best is None:
        return {"feasible": False, "tau": tau}
    return {"feasible": True, "tau": tau, "max_age_s": best[1][0], "rule": best[1][1], "val_UAR": best[0][0],
            "val_LDSR": best[0][1], "val_deferral": best[0][2]}
