"""FARE v0.3 calibration: maximise LDSR s.t. UAR <= tau, revocation exposure <= eps AND
key-compromise acceptance <= kappa (DECISIONS D-34..D-37).

Extends ``calibration_v2`` (unchanged) with
  * a third constraint estimated on the key-compromise set KC: the authorized share of offline
    primary-key-compromise attempts whose values are NOT attacker-targeted (alpha = 0);
  * the signed ``assurance_floor`` (none / uv_available / all) as a calibrated policy parameter.
Feasibility uses one-sided 95 % Wilson upper bounds for all three rates (D-29). Selection: for
EACH floor, the top-k weight vectors on TRAIN (each with its best feasible age/threshold point);
the final (floor, weights, age, thresholds) is chosen on VALIDATION among those 3k candidates;
ties -> lower UAR, exposure, KC acceptance, deferral. The TEST split is never read.
"""
from __future__ import annotations

import numpy as np
import pandas as pd

from ..protocol import fare
from .calibration import assert_no_test, b3_grid_s, b3f_grid, b3f_params
from .calibration_v2 import GridEvaluator, _groups_mix, _groups_rev, simplex, upper_bound
from .replay import AUTH, DEF, ProposedParams, Replayer


def _groups_kc(df: pd.DataFrame) -> dict[str, np.ndarray]:
    off = ~df["online"].to_numpy(bool)
    return {"kc": (df["attack"].to_numpy() == "compromise") & off}


def cell(tau: float, eps: float, kappa: float) -> str:
    return f"{tau}|{eps}|{kappa}"


def _div(a, n):
    return a / n if n else np.full_like(a, np.nan, dtype=float)


def _metric_grid(evs, weights, age, mode: str) -> dict:
    cm, cr, ck = (e.counts(weights, age) for e in evs)
    return {"UAR": _div(cm["unauth"][0], cm["unauth"][2]), "LDSR": _div(cm["legit"][0], cm["legit"][2]),
            "deferral": _div(cm["off"][1], cm["off"][2]), "EXP": _div(cr["rev"][0], cr["rev"][2]),
            "EXP_value": _div(cr["rev_value"][0], cr["rev_value"][2]), "KC": _div(ck["kc"][0], ck["kc"][2]),
            "UAR_bound": upper_bound(cm["unauth"][0], cm["unauth"][2], mode),
            "EXP_bound": upper_bound(cr["rev"][0], cr["rev"][2], mode),
            "KC_bound": upper_bound(ck["kc"][0], ck["kc"][2], mode)}


def _best(cands: list[dict]) -> dict | None:
    return min(cands, key=lambda c: (-c["LDSR"], c["UAR"], c["EXP"], c["KC"], c["deferral"]), default=None)


def calibrate_proposed_v3(sets: dict, cfg: dict, cells: list[tuple[float, float, float]], floors=None,
                          weight_grid=None, ages=None, n_features: int | None = None) -> dict:
    """``sets``: {"mix"|"rev"|"kc": {"train": df, "validation": df}}. Returns {"tau|eps|kappa": selection}."""
    for s in sets.values():
        for d in s.values():
            assert_no_test(d)
    v3 = cfg["experiment_plan"]["v3"]
    th = cfg["experiment_plan"]["calibration"]["threshold_grid"]
    floors = floors or v3["assurance_floors"]
    grid = weight_grid or [w + (0.0,) * (len(fare.FEATURES) - len(w))
                           for w in simplex(v3["weight_grid_step"], n_features or len(v3["features"]))]
    ages = ages or v3["max_age_grid_s"]
    mode = v3.get("constraint_bound", "wilson_upper_95")
    vfloor = cfg["fare"]["policy"].get("require_step_up_min_value_krw", 0)
    groups = {"mix": _groups_mix, "rev": _groups_rev, "kc": _groups_kc}
    ev = {(split, fl): tuple(GridEvaluator(sets[k][split], cfg, th, groups[k](sets[k][split]), vfloor, True, fl)
                             for k in ("mix", "rev", "kc"))
          for split in ("train", "validation") for fl in floors}
    valid = np.triu(np.ones((len(th), len(th)), bool))[None]
    cache: dict = {}

    def best_point(split, fl, w, tau, eps, kappa):
        key = (split, fl, tuple(w))
        if key not in cache:
            Ms = [_metric_grid(ev[(split, fl)], w, a, mode) for a in ages]
            cache[key] = {k: np.stack([M[k] for M in Ms]) for k in Ms[0]}
        M = cache[key]
        ok = (valid & (M["UAR_bound"] <= tau + 1e-12) & (M["EXP_bound"] <= eps + 1e-12)
              & (M["KC_bound"] <= kappa + 1e-12) & ~np.isnan(M["LDSR"]))
        idx = np.flatnonzero(ok)
        if not len(idx):
            return None
        f = {k: v.ravel()[idx] for k, v in M.items()}
        b = idx[np.lexsort((f["deferral"], f["KC"], f["EXP"], f["UAR"], -f["LDSR"]))[0]]
        a, i, j = np.unravel_index(b, M["UAR"].shape)
        return {"weights": list(w), "assurance_floor": fl, "max_age_s": int(ages[a]), "step_up": float(th[i]),
                "defer": float(th[j]), **{k: float(v[a, i, j]) for k, v in M.items()}}

    res = {}
    for tau, eps, kappa in cells:
        top = []
        for fl in floors:
            per_w = [(w, b) for w in grid if (b := best_point("train", fl, w, tau, eps, kappa)) is not None]
            per_w.sort(key=lambda t: (t[1]["LDSR"], -t[1]["UAR"]), reverse=True)
            top += [(fl, w) for w, _ in per_w[: v3["top_k_weight_vectors"]]]
        chosen = _best([p for p in (best_point("validation", fl, w, tau, eps, kappa) for fl, w in top) if p is not None])
        key = cell(tau, eps, kappa)
        if chosen is None:
            res[key] = {"feasible": False, "tau": tau, "eps": eps, "kappa": kappa}
            continue
        res[key] = {"feasible": True, "tau": tau, "eps": eps, "kappa": kappa, "weights": chosen["weights"],
                    "assurance_floor": chosen["assurance_floor"], "max_age_s": chosen["max_age_s"],
                    "step_up": chosen["step_up"], "defer": chosen["defer"], "step_up_floor_krw": vfloor,
                    "step_up_enabled": True, "bound": mode, "train_top": [[fl, list(w)] for fl, w in top],
                    **{f"val_{k}": chosen[k] for k in ("UAR", "LDSR", "deferral", "EXP", "EXP_value", "KC",
                                                      "UAR_bound", "EXP_bound", "KC_bound")}}
    return res


def rates(dec: np.ndarray, df: pd.DataFrame, kind: str, mode: str = "wilson_upper_95") -> dict:
    a = dec == AUTH
    if kind == "mix":
        g = _groups_mix(df)
        return {"UAR": a[g["unauth"]].mean() if g["unauth"].any() else np.nan,
                "UAR_bound": float(upper_bound(a[g["unauth"]].sum(), int(g["unauth"].sum()), mode)),
                "LDSR": a[g["legit"]].mean() if g["legit"].any() else np.nan, "deferral": (dec == DEF)[g["off"]].mean()}
    if kind == "rev":
        g = _groups_rev(df)
        return {"EXP": a[g["rev"]].mean() if g["rev"].any() else np.nan,
                "EXP_bound": float(upper_bound(a[g["rev"]].sum(), int(g["rev"].sum()), mode)),
                "EXP_value": (a * g["rev_value"]).sum() / g["rev_value"].sum() if g["rev_value"].sum() else np.nan}
    g = _groups_kc(df)["kc"]
    return {"KC": a[g].mean() if g.any() else np.nan, "KC_bound": float(upper_bound(a[g].sum(), int(g.sum()), mode))}


def _select_fixed(cands, va: dict, cfg, decide, tau, eps, kappa) -> dict | None:
    """Validation-only selection for the 1-2 parameter comparators under the three constraints."""
    mode = cfg["experiment_plan"]["v3"].get("constraint_bound", "wilson_upper_95")
    rp = {k: Replayer(d, cfg) for k, d in va.items()}
    pts = []
    for c in cands:
        m, r, k = (rates(decide(rp[s], c), va[s], s, mode) for s in ("mix", "rev", "kc"))
        if m["UAR_bound"] <= tau + 1e-12 and r["EXP_bound"] <= eps + 1e-12 and k["KC_bound"] <= kappa + 1e-12:
            pts.append({"param": c, **m, **r, **k})
    return _best(pts)


_VAL_KEYS = ("UAR", "LDSR", "deferral", "EXP", "EXP_value", "KC", "UAR_bound", "EXP_bound", "KC_bound")


def calibrate_b3f_v3(va: dict, cfg, cells) -> dict:
    """``va``: {"mix"|"rev"|"kc": validation df executed by PROPOSED (B3F is replayed from the same evidence)."""
    for d in va.values():
        assert_no_test(d)
    out = {}
    for tau, eps, kappa in cells:
        b = _select_fixed(b3f_grid(cfg), va, cfg, lambda rp, c: rp.proposed(b3f_params(cfg, *c)), tau, eps, kappa)
        out[cell(tau, eps, kappa)] = ({"feasible": True, "tau": tau, "eps": eps, "kappa": kappa,
                                       "max_age_s": int(b["param"][0]), "rule": b["param"][1],
                                       **{f"val_{k}": b[k] for k in _VAL_KEYS}}
                                      if b else {"feasible": False, "tau": tau, "eps": eps, "kappa": kappa})
    return out


def calibrate_b3_v3(va: dict, cfg, cells) -> dict:
    """``va``: validation dfs executed by B3."""
    for d in va.values():
        assert_no_test(d)
    out = {}
    for tau, eps, kappa in cells:
        b = _select_fixed(b3_grid_s(cfg), va, cfg, lambda rp, a: rp.baseline(True, a), tau, eps, kappa)
        out[cell(tau, eps, kappa)] = ({"feasible": True, "tau": tau, "eps": eps, "kappa": kappa, "max_age_s": int(b["param"]),
                                       **{f"val_{k}": b[k] for k in _VAL_KEYS}}
                                      if b else {"feasible": False, "tau": tau, "eps": eps, "kappa": kappa})
    return out


def params_of(sel: dict) -> ProposedParams:
    return ProposedParams(tuple(sel["weights"]), sel["step_up"], sel["defer"], sel["max_age_s"],
                          sel.get("step_up_floor_krw", 500000), sel.get("step_up_enabled", True),
                          sel.get("assurance_floor", "none"))
