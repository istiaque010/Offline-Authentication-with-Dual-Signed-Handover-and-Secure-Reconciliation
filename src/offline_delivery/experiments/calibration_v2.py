"""FARE v0.2 calibration: maximise LDSR subject to UAR <= tau AND revocation exposure <= eps.

Differences from v0.1 (``calibration.py``, unchanged), see DECISIONS D-27..D-29:
  * a second security constraint - revocation exposure (authorized share of attempts whose
    order was revoked after the last signed snapshot) - estimated on a revocation-enriched
    calibration set, because revocations are too rare in the operational mix to estimate it;
  * the signed status-age limit is calibrated (it was fixed at 8 h for PROPOSED in v0.1 while
    B3/B3F had theirs tuned);
  * a fifth feature, staleness x value (``fare.FEATURES``).
Feasibility (``v2.constraint_bound``): ``wilson_upper_95`` (default, D-29) requires the one-sided
95 % Wilson UPPER bound of UAR and of exposure to meet tau / eps - a guard against the
winner's curse of selecting among ~10^6 configurations on rare events; ``point`` uses the
point estimates (v0.1 behaviour). The same rule is applied to PROPOSED, B3F and B3.
Selection: top-k weight vectors on TRAIN (each with its best feasible age/threshold point),
final (weights, age, thresholds) on VALIDATION; ties -> lower UAR, lower exposure, lower
deferral. The TEST split is never read here (``assert_no_test``).

``GridEvaluator`` evaluates the PROPOSED decision rule for ALL (step_up, defer) pairs of the
threshold grid at once by bucketing risk scores; it is exact (equality with
``Replayer.proposed`` is unit-tested and re-checked in the stage run).
"""
from __future__ import annotations

import itertools

import numpy as np
import pandas as pd

from ..protocol import fare
from .calibration import assert_no_test, b3_grid_s, b3f_grid, b3f_params
from .replay import AUTH, DEF, ProposedParams, Replayer


def simplex(step: float, dims: int) -> list[tuple[float, ...]]:
    k = int(round(1 / step))
    return [tuple(round(x * step, 10) for x in c) for c in itertools.product(range(k + 1), repeat=dims) if sum(c) == k]


class GridEvaluator:
    """Counts of AUTHORIZED / DEFERRED decisions per weighted row group for every threshold pair."""

    def __init__(self, df: pd.DataFrame, cfg: dict, thresholds: list[float], groups: dict[str, np.ndarray],
                 floor_krw: int, step_up_enabled: bool = True, assurance_floor: str = "none"):
        self.rp = Replayer(df, cfg)
        rp = self.rp
        self.T = np.asarray(thresholds, float)
        assert (np.diff(self.T) > 0).all(), "threshold grid must be strictly increasing"
        self.G = {k: np.asarray(v, float) for k, v in groups.items()}
        self.floor = (rp.value >= floor_krw) if floor_krw else np.zeros(len(df), bool)
        self.floor |= fare.floor_applies(assurance_floor, rp.has_uv)  # rows forced to STEP_UP below defer
        self.a_std = rp.sig_ok.astype(float)
        if step_up_enabled:
            self.a_su = (rp.has_uv & rp.sig_ok & rp.uv_valid).astype(float)
            self.d_su = (~rp.has_uv | (rp.has_uv & rp.sig_ok & ~rp.uv_valid & ~rp.uv_invalid)).astype(float)
        else:
            self.a_su, self.d_su = np.zeros(len(df)), np.ones(len(df))
        n = len(self.T)
        self.valid = np.triu(np.ones((n, n), bool))  # step_up index i <= defer index j

    def counts(self, weights, max_age_s: int) -> dict[str, tuple[np.ndarray, np.ndarray, float]]:
        rp, n = self.rp, len(self.T)
        stale = rp.pass_ & (rp.age > max_age_s)
        online = rp.pass_ & ~stale & rp.online
        m = rp.pass_ & ~stale & ~rp.online
        fixed_a = (online & rp.sig_ok).astype(float)
        fixed_d = ((rp.pre == DEF) | stale).astype(float)
        k = np.searchsorted(self.T - 1e-12, rp.risk(weights, max_age_s), side="right")  # #thresholds t with r >= t
        nf, fl = (m & ~self.floor).astype(float), (m & self.floor).astype(float)

        def cum(w):  # C(t) = sum of w over rows with k <= t, t = 0..n-1
            return np.cumsum(np.bincount(k, weights=w, minlength=n + 1))[:n]

        out = {}
        for g, gw in self.G.items():
            c_astd, c_asu, c_dsu, c_1 = (cum(gw * nf * self.a_std), cum(gw * nf * self.a_su), cum(gw * nf * self.d_su),
                                         cum(gw * nf))
            f_asu, f_dsu, f_1 = cum(gw * fl * self.a_su), cum(gw * fl * self.d_su), cum(gw * fl)
            i, j = np.arange(n)[:, None], np.arange(n)[None, :]
            auth = (gw * fixed_a).sum() + c_astd[i] + c_asu[j] - c_asu[i] + f_asu[j]
            dfr = ((gw * fixed_d).sum() + (np.sum(gw * nf) - c_1[j]) + c_dsu[j] - c_dsu[i]
                   + (np.sum(gw * fl) - f_1[j]) + f_dsu[j])
            out[g] = (auth, dfr, float(gw.sum()))
        return out


def _groups_mix(df: pd.DataFrame) -> dict[str, np.ndarray]:
    off = ~df["online"].to_numpy(bool)
    un = df["truth_unauthorized"].to_numpy(bool)
    return {"unauth": un & off, "legit": ~un & off, "off": off}


def _groups_rev(df: pd.DataFrame) -> dict[str, np.ndarray]:
    off = ~df["online"].to_numpy(bool)
    rv = df["truth_revoked_unknown_offline"].to_numpy(bool) & off
    return {"rev": rv, "rev_value": rv * df["value_krw"].to_numpy(float)}


Z95 = 1.6448536269514722  # one-sided 95 %


def upper_bound(k, n, mode: str):
    """Point estimate (``point``) or one-sided 95 % Wilson upper bound (``wilson_upper_95``)."""
    k = np.asarray(k, float)
    if not n:
        return np.full_like(k, np.nan)
    p = k / n
    if mode == "point":
        return p
    z2 = Z95 * Z95
    return (p + z2 / (2 * n) + Z95 * np.sqrt(p * (1 - p) / n + z2 / (4 * n * n))) / (1 + z2 / n)


def _metric_grid(ev_mix: GridEvaluator, ev_rev: GridEvaluator, weights, age, mode: str):
    cm, cr = ev_mix.counts(weights, age), ev_rev.counts(weights, age)
    div = lambda a, n: a / n if n else np.full_like(a, np.nan)
    return {"UAR": div(cm["unauth"][0], cm["unauth"][2]), "LDSR": div(cm["legit"][0], cm["legit"][2]),
            "deferral": div(cm["off"][1], cm["off"][2]), "EXP": div(cr["rev"][0], cr["rev"][2]),
            "EXP_value": div(cr["rev_value"][0], cr["rev_value"][2]),
            "UAR_bound": upper_bound(cm["unauth"][0], cm["unauth"][2], mode),
            "EXP_bound": upper_bound(cr["rev"][0], cr["rev"][2], mode)}


def _best(cands: list[dict]) -> dict | None:
    """Lexicographic: max LDSR, then min UAR, min exposure, min deferral."""
    return min(cands, key=lambda c: (-c["LDSR"], c["UAR"], c["EXP"], c["deferral"]), default=None)


def calibrate_proposed_v2(mix_tr, mix_va, rev_tr, rev_va, cfg: dict, cells: list[tuple[float, float]],
                          weight_grid=None, ages=None, step_up_enabled: bool = True) -> dict:
    """Returns {"tau|eps": selection}. ``weight_grid`` entries may have 4 (v0.1 features) or 5 weights."""
    for d in (mix_tr, mix_va, rev_tr, rev_va):
        assert_no_test(d)
    v2 = cfg["experiment_plan"]["v2"]
    th = cfg["experiment_plan"]["calibration"]["threshold_grid"]
    grid = weight_grid or simplex(v2["weight_grid_step"], len(fare.FEATURES))
    ages = ages or v2["max_age_grid_s"]
    mode = v2.get("constraint_bound", "wilson_upper_95")
    floor = cfg["fare"]["policy"].get("require_step_up_min_value_krw", 0)
    ev = {s: (GridEvaluator(m, cfg, th, _groups_mix(m), floor, step_up_enabled),
              GridEvaluator(r, cfg, th, _groups_rev(r), floor, step_up_enabled))
          for s, (m, r) in (("train", (mix_tr, rev_tr)), ("validation", (mix_va, rev_va)))}
    valid = ev["train"][0].valid[None]
    cache: dict = {}

    def best_point(split, w, tau, eps):
        """Best feasible (age, step_up, defer) for one weight vector (vectorised lexicographic argmin)."""
        key = (split, tuple(w))
        if key not in cache:
            Ms = [_metric_grid(*ev[split], w, a, mode) for a in ages]
            cache[key] = {k: np.stack([M[k] for M in Ms]) for k in Ms[0]}
        M = cache[key]
        ok = valid & (M["UAR_bound"] <= tau + 1e-12) & (M["EXP_bound"] <= eps + 1e-12) & ~np.isnan(M["LDSR"])
        idx = np.flatnonzero(ok)
        if not len(idx):
            return None
        f = {k: v.ravel()[idx] for k, v in M.items()}
        b = idx[np.lexsort((f["deferral"], f["EXP"], f["UAR"], -f["LDSR"]))[0]]
        a, i, j = np.unravel_index(b, M["UAR"].shape)
        return {"weights": list(w), "max_age_s": int(ages[a]), "step_up": float(th[i]), "defer": float(th[j]),
                **{k: float(v[a, i, j]) for k, v in M.items()}}

    res = {}
    for tau, eps in cells:
        per_w = []
        for w in grid:
            b = best_point("train", w, tau, eps)
            if b is not None:
                per_w.append((w, b))
        per_w.sort(key=lambda t: (t[1]["LDSR"], -t[1]["UAR"]), reverse=True)
        top = [w for w, _ in per_w[: v2["top_k_weight_vectors"]]]
        chosen = _best([p for p in (best_point("validation", w, tau, eps) for w in top) if p is not None])
        if chosen is None:
            res[f"{tau}|{eps}"] = {"feasible": False, "tau": tau, "eps": eps}
            continue
        res[f"{tau}|{eps}"] = {"feasible": True, "tau": tau, "eps": eps, "weights": chosen["weights"],
                               "max_age_s": chosen["max_age_s"], "step_up": chosen["step_up"], "defer": chosen["defer"],
                               "step_up_floor_krw": floor, "step_up_enabled": step_up_enabled,
                               "val_UAR": chosen["UAR"], "val_LDSR": chosen["LDSR"], "val_deferral": chosen["deferral"],
                               "val_EXP": chosen["EXP"], "val_EXP_value": chosen["EXP_value"],
                               "val_UAR_bound": chosen["UAR_bound"], "val_EXP_bound": chosen["EXP_bound"], "bound": mode,
                               "train_top_k": [list(x) for x in top]}
    return res


def _rates(dec: np.ndarray, df: pd.DataFrame, kind: str, mode: str) -> dict:
    a = dec == AUTH
    if kind == "mix":
        g = _groups_mix(df)
        return {"UAR": a[g["unauth"]].mean() if g["unauth"].any() else np.nan,
                "UAR_bound": float(upper_bound(a[g["unauth"]].sum(), int(g["unauth"].sum()), mode)),
                "LDSR": a[g["legit"]].mean() if g["legit"].any() else np.nan, "deferral": (dec == DEF)[g["off"]].mean()}
    g = _groups_rev(df)
    return {"EXP": a[g["rev"]].mean() if g["rev"].any() else np.nan,
            "EXP_bound": float(upper_bound(a[g["rev"]].sum(), int(g["rev"].sum()), mode)),
            "EXP_value": (a * g["rev_value"]).sum() / g["rev_value"].sum() if g["rev_value"].sum() else np.nan}


def _select_fixed(cands: list[tuple], mix_va, rev_va, cfg, decide, tau, eps) -> dict | None:
    """Validation-only selection for 1-2 parameter comparators (as in v0.1)."""
    rm, rr = Replayer(mix_va, cfg), Replayer(rev_va, cfg)
    mode = cfg["experiment_plan"]["v2"].get("constraint_bound", "wilson_upper_95")
    pts = []
    for c in cands:
        m, r = _rates(decide(rm, c), mix_va, "mix", mode), _rates(decide(rr, c), rev_va, "rev", mode)
        if m["UAR_bound"] <= tau + 1e-12 and r["EXP_bound"] <= eps + 1e-12:
            pts.append({"param": c, **m, **r})
    return _best(pts)


def calibrate_b3_v2(mix_va, rev_va, cfg, cells) -> dict:
    assert_no_test(mix_va)
    assert_no_test(rev_va)
    out = {}
    for tau, eps in cells:
        b = _select_fixed(b3_grid_s(cfg), mix_va, rev_va, cfg, lambda rp, a: rp.baseline(True, a), tau, eps)
        out[f"{tau}|{eps}"] = ({"feasible": True, "tau": tau, "eps": eps, "max_age_s": int(b["param"]),
                                **{f"val_{k}": b[k] for k in ("UAR", "LDSR", "deferral", "EXP", "EXP_value", "UAR_bound", "EXP_bound")}}
                               if b else {"feasible": False, "tau": tau, "eps": eps})
    return out


def calibrate_b3f_v2(mix_va, rev_va, cfg, cells) -> dict:
    assert_no_test(mix_va)
    assert_no_test(rev_va)
    out = {}
    for tau, eps in cells:
        b = _select_fixed(b3f_grid(cfg), mix_va, rev_va, cfg, lambda rp, c: rp.proposed(b3f_params(cfg, *c)), tau, eps)
        out[f"{tau}|{eps}"] = ({"feasible": True, "tau": tau, "eps": eps, "max_age_s": int(b["param"][0]),
                                "rule": b["param"][1], **{f"val_{k}": b[k] for k in ("UAR", "LDSR", "deferral", "EXP", "EXP_value", "UAR_bound", "EXP_bound")}}
                               if b else {"feasible": False, "tau": tau, "eps": eps})
    return out


def params_of(sel: dict) -> ProposedParams:
    return ProposedParams(tuple(sel["weights"]), sel["step_up"], sel["defer"], sel["max_age_s"],
                          sel.get("step_up_floor_krw", 500000), sel.get("step_up_enabled", True))
