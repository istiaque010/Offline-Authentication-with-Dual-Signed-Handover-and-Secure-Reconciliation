"""Derived datasets for stage v2 (one processed CSV per v0.2 figure/table).

Reads only results/raw/<stage>/ (+ calibration.json, + the v0.1 SAR benchmark for the
historical comparison) and writes results/processed/<stage>/. Nothing here invents values.
Test-split metrics at the PRIMARY cell come from the confirmatory EXECUTION; every other
cell/sweep point is evaluated by decision replay of the explore evidence (exact, D-15).
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from ..config import ROOT, load_config
from . import calibration_v2 as cv2
from .calibration import b3f_params
from .metrics import rate, summarize, wilson
from .replay import AUTH, DEF, Replayer
from .statistics import holm, mcnemar_exact, paired_bootstrap_diff
from .v2 import EXPLORE_SYSTEMS, LABELS, specs

ORDER = {s: i for i, s in enumerate(LABELS)}


def _load(stage: str, name: str) -> pd.DataFrame:
    return pd.read_json(ROOT / "results" / "raw" / stage / name, lines=True)


def _vexp(auth: np.ndarray, d: pd.DataFrame) -> float:
    m = d["truth_revoked_unknown_offline"].to_numpy(bool) & ~d["online"].to_numpy(bool)
    v = d["value_krw"].to_numpy(float) * m
    return float((auth * v).sum() / v.sum()) if v.sum() else np.nan


def _paired(a: np.ndarray, b: np.ndarray, strata: np.ndarray, B: int, seed: int) -> dict:
    d, lo, hi = paired_bootstrap_diff(a, b, strata, B, seed=seed)
    n10, n01, p = mcnemar_exact(a, b)
    return {"effect_pp": 100 * d, "ci95_low_pp": 100 * lo, "ci95_high_pp": 100 * hi, "p_value": p,
            "discordant_first_only": n10, "discordant_second_only": n01, "n": int(len(a))}


def analyse_v2(stage: str = "v2", cfg: dict | None = None, log=print):
    cfg = cfg or load_config()
    plan, v2 = cfg["experiment_plan"], cfg["experiment_plan"]["v2"]
    B = plan["bootstrap_resamples"]
    out = ROOT / "results" / "processed" / stage
    calib = json.loads((out / "calibration.json").read_text(encoding="utf-8"))
    prim = calib["primary"]
    S = specs(cfg, calib)
    ex = _load(stage, "trials_explore.jsonl")
    cf = _load(stage, "trials_confirm.jsonl")
    des = _load(stage, "trials_designed.jsonl")
    sens = _load(stage, "trials_sensitivity.jsonl")
    fam = _load(stage, "trials_families.jsonl")

    # ---------------- VT02: confirmatory test metrics, all systems (actual execution)
    rows = []
    for s, g in cf.groupby("system"):
        mix = g[(g["set"] == "mix") & ~g["online"].astype(bool)]
        rv = g[(g["set"] == "rev") & ~g["online"].astype(bool)]
        sm, sr = summarize(mix), summarize(rv)
        for k in ("UAR", "LDSR", "LDSR_final", "deferral_legit", "false_rejection"):
            rows.append({"system": s, "metric": k, "population": "MIX test (operational)", **sm[k]})
        rows.append({"system": s, "metric": "revocation_exposure", "population": "MIX test (operational)", **sm["revocation_exposure"]})
        rows.append({"system": s, "metric": "revocation_exposure", "population": "REV test (enriched)", **sr["revocation_exposure"]})
        a = (rv["decision"] == "AUTHORIZED").to_numpy()
        rows.append({"system": s, "metric": "value_weighted_exposure", "population": "REV test (enriched)", "rate": _vexp(a, rv),
                     "k": np.nan, "n": int(rv["truth_revoked_unknown_offline"].sum()), "ci_low": np.nan, "ci_high": np.nan})
    met = pd.DataFrame(rows)
    met["o"] = met["system"].map(ORDER)
    met.sort_values(["o", "metric", "population"]).drop(columns="o").to_csv(out / "metrics_v2.csv", index=False)

    # test explore evidence per set/system (replay basis for every non-executed point)
    tst = {set_: {s: ex[(ex["set"] == set_) & (ex["system"] == s) & (ex["split"] == "test")].sort_values("case_id").reset_index(drop=True)
                  for s in EXPLORE_SYSTEMS} for set_ in ("mix", "rev")}
    rp = {set_: {s: Replayer(d, cfg) for s, d in v.items()} for set_, v in tst.items()}
    mk = {set_: (~tst[set_]["PROPOSED"]["online"].to_numpy(bool), tst[set_]["PROPOSED"]["truth_unauthorized"].to_numpy(bool),
                 tst[set_]["PROPOSED"]["truth_revoked_unknown_offline"].to_numpy(bool)) for set_ in tst}

    def evaluate(method: str, sel: dict) -> dict:
        res = {}
        for set_ in ("mix", "rev"):
            if method == "B3":
                dec = rp[set_]["B3"].baseline(True, sel["max_age_s"])
            elif method == "B3F":
                dec = rp[set_]["PROPOSED"].proposed(b3f_params(cfg, sel["max_age_s"], sel["rule"]))
            else:
                dec = rp[set_]["PROPOSED"].proposed(cv2.params_of(sel))
            res[set_] = dec
        o, u, _ = mk["mix"]
        orv, _, r = mk["rev"]
        a, ar = res["mix"] == AUTH, res["rev"] == AUTH
        ld, ua, ex_ = (int(a[o & ~u].sum()), int((o & ~u).sum())), (int(a[o & u].sum()), int((o & u).sum())), \
            (int(ar[orv & r].sum()), int((orv & r).sum()))
        return {"UAR": ua[0] / ua[1], "LDSR": ld[0] / ld[1], "deferral": float((res["mix"] == DEF)[o].mean()),
                "EXP": ex_[0] / ex_[1] if ex_[1] else np.nan, "EXP_value": _vexp(ar, tst["rev"]["PROPOSED"]),
                "LDSR_ci": wilson(*ld)[1:], "EXP_ci": wilson(*ex_)[1:], "UAR_ci": wilson(*ua)[1:], "_auth": a, "_auth_rev": ar}

    # ---------------- V01 trade-off: selected operating points per (tau, eps) cell, test replay
    rows, auths = [], {}
    for c in calib["cells"]:
        tau, eps = map(float, c.split("|"))
        for method, key in (("PROPOSED", "proposed"), ("B3F", "b3f"), ("B3", "b3")):
            sel = calib[key][c]
            if not sel.get("feasible"):
                rows.append({"tau": tau, "eps": eps, "system": method, "feasible": False})
                continue
            e = evaluate(method, sel)
            auths[(c, method)] = e
            rows.append({"tau": tau, "eps": eps, "system": method, "feasible": True,
                         "config": json.dumps({k: sel.get(k) for k in ("weights", "max_age_s", "step_up", "defer", "rule") if k in sel}),
                         **{k: e[k] for k in ("UAR", "LDSR", "deferral", "EXP", "EXP_value")},
                         "LDSR_ci_low": e["LDSR_ci"][0], "LDSR_ci_high": e["LDSR_ci"][1],
                         "EXP_ci_low": e["EXP_ci"][0], "EXP_ci_high": e["EXP_ci"][1],
                         "val_UAR": sel["val_UAR"], "val_EXP": sel["val_EXP"], "val_LDSR": sel["val_LDSR"]})
    e01 = evaluate("PROPOSED", calib["v01"])
    rows.append({"tau": float(plan["tau_primary"]), "eps": np.nan, "system": "PROPOSED_v01", "feasible": True,
                 "config": json.dumps({k: calib["v01"][k] for k in ("weights", "max_age_s", "step_up", "defer")}),
                 **{k: e01[k] for k in ("UAR", "LDSR", "deferral", "EXP", "EXP_value")},
                 "LDSR_ci_low": e01["LDSR_ci"][0], "LDSR_ci_high": e01["LDSR_ci"][1],
                 "EXP_ci_low": e01["EXP_ci"][0], "EXP_ci_high": e01["EXP_ci"][1]})
    pd.DataFrame(rows).to_csv(out / "tradeoff_v2.csv", index=False)

    # ---------------- VT03 hypothesis tests
    o, u, _ = mk["mix"]
    lg = o & ~u
    strata = tst["mix"]["PROPOSED"]["seed"].to_numpy()
    orv, _, r = mk["rev"]
    rmask = orv & r
    strata_r = tst["rev"]["PROPOSED"]["seed"].to_numpy()
    conf = {s: cf[(cf["system"] == s)].set_index(["set", "case_id"]) for s in cf["system"].unique()}

    def actual(s, set_):  # actual executed decisions aligned to the replay ordering
        ids = tst[set_]["PROPOSED"]["case_id"]
        return (conf[s].loc[set_].loc[ids, "decision"] == "AUTHORIZED").to_numpy()

    t10 = []
    if "PROPOSED" in conf:
        P = actual("PROPOSED", "mix")
        for comp, hyp in (("B3F", "H1 (primary)"), ("B3", "H2")):
            if comp in conf:
                C = actual(comp, "mix")
                t10.append({"hypothesis": hyp, "family": "confirmatory", "comparison": f"LDSR PROPOSED - {comp}",
                            "cell": prim, "basis": "confirmatory execution, MIX test legit offline",
                            "PROPOSED_rate": P[lg].mean(), "comparator_rate": C[lg].mean(),
                            "PROPOSED_test_UAR": P[o & u].mean(), "comparator_test_UAR": C[o & u].mean(),
                            **_paired(P[lg], C[lg], strata[lg], B, seed=1)})
        Pr, Vr = actual("PROPOSED", "rev"), actual("PROPOSED_v01", "rev")
        t10.append({"hypothesis": "H3", "family": "confirmatory", "comparison": "Revocation exposure PROPOSED - PROPOSED_v01",
                    "cell": prim, "basis": "confirmatory execution, REV test revoked-unknown offline",
                    "PROPOSED_rate": Pr[rmask].mean(), "comparator_rate": Vr[rmask].mean(),
                    **_paired(Pr[rmask], Vr[rmask], strata_r[rmask], B, seed=2)})
        V = actual("PROPOSED_v01", "mix")
        t10.append({"hypothesis": "H4", "family": "confirmatory", "comparison": "LDSR PROPOSED - PROPOSED_v01 (availability cost)",
                    "cell": prim, "basis": "confirmatory execution, MIX test legit offline",
                    "PROPOSED_rate": P[lg].mean(), "comparator_rate": V[lg].mean(),
                    "PROPOSED_test_UAR": P[o & u].mean(), "comparator_test_UAR": V[o & u].mean(),
                    **_paired(P[lg], V[lg], strata[lg], B, seed=3)})
    for r_, pa in zip(t10, holm([x["p_value"] for x in t10])):
        r_["p_holm"] = pa
    sec = []
    for c in calib["cells"]:
        if c == prim or (c, "PROPOSED") not in auths or (c, "B3F") not in auths:
            continue
        a_, b_ = auths[(c, "PROPOSED")]["_auth"], auths[(c, "B3F")]["_auth"]
        sec.append({"hypothesis": "S", "family": "secondary (other tau|eps cells, replay)", "comparison": "LDSR PROPOSED - B3F",
                    "cell": c, "basis": "replay of explore evidence, MIX test legit offline",
                    "PROPOSED_rate": a_[lg].mean(), "comparator_rate": b_[lg].mean(),
                    "PROPOSED_test_UAR": a_[o & u].mean(), "comparator_test_UAR": b_[o & u].mean(),
                    **_paired(a_[lg], b_[lg], strata[lg], B, seed=4)})
    for r_, pa in zip(sec, holm([x["p_value"] for x in sec])):
        r_["p_holm"] = pa
    pd.DataFrame(t10 + sec).to_csv(out / "hypothesis_tests_v2.csv", index=False)

    # ---------------- VT04 ablation (each variant calibrated at the primary cell; test replay)
    rows = []
    full = None
    for name, sel in calib["ablations"].items():
        if not sel.get("feasible", True) or "weights" not in sel:
            rows.append({"variant": name, "feasible": False})
            continue
        e = evaluate("PROPOSED", sel)
        if full is None:
            full = e
        row = {"variant": name, "feasible": True, "weights": json.dumps(sel["weights"]), "max_age_s": sel["max_age_s"],
               "step_up": sel["step_up"], "defer": sel["defer"], "test_UAR": e["UAR"], "test_LDSR": e["LDSR"],
               "test_exposure": e["EXP"], "test_value_weighted_exposure": e["EXP_value"]}
        if e is not full:
            d = _paired(e["_auth"][lg], full["_auth"][lg], strata[lg], B, seed=5)
            x = _paired(e["_auth_rev"][rmask], full["_auth_rev"][rmask], strata_r[rmask], B, seed=6)
            row.update(LDSR_diff_vs_full_pp=d["effect_pp"], LDSR_ci_low_pp=d["ci95_low_pp"], LDSR_ci_high_pp=d["ci95_high_pp"],
                       EXP_diff_vs_full_pp=x["effect_pp"], EXP_ci_low_pp=x["ci95_low_pp"], EXP_ci_high_pp=x["ci95_high_pp"])
        rows.append(row)
    pd.DataFrame(rows).to_csv(out / "ablation_v2.csv", index=False)

    # ---------------- V02 freshness-limit x defer-threshold grid for the selected PROPOSED weights
    P0 = calib["proposed"][prim]
    rows = []
    if P0.get("feasible"):
        th = plan["calibration"]["threshold_grid"]
        for age in v2["max_age_grid_s"]:
            for de in th:
                if de < P0["step_up"]:
                    continue
                e = evaluate("PROPOSED", dict(P0, max_age_s=age, defer=de))
                rows.append({"max_age_min": age // 60, "defer": de, "step_up": P0["step_up"], "UAR": e["UAR"], "LDSR": e["LDSR"],
                             "EXP": e["EXP"], "selected": age == P0["max_age_s"] and de == P0["defer"]})
    pd.DataFrame(rows).to_csv(out / "grid_v2.csv", index=False)

    # ---------------- V03 F04 staleness factorial / V04 correlated compromise (actual execution)
    a = lambda g: (g["decision"] == "AUTHORIZED").to_numpy()

    def wrows(df, by, num, den, metric):
        rr = []
        for key, g in df.groupby(by):
            key = key if isinstance(key, tuple) else (key,)
            rr.append({**dict(zip(by, key)), "metric": metric, **rate(num(g), den(g))})
        return rr

    f4 = des[des["family"] == "F04"].copy()
    f4["status_age_min"] = (f4["true_status_age_s"] // 60).astype(int)
    rr = wrows(f4, ["system", "status_age_min"], a, lambda g: g["truth_revoked_unknown_offline"].to_numpy(bool), "revocation_exposure")
    rr += wrows(f4, ["system", "status_age_min"], a, lambda g: ~g["truth_unauthorized"].to_numpy(bool), "LDSR_authorized")
    pd.DataFrame(rr).to_csv(out / "f04_v2.csv", index=False)
    co = des[des["family"] == "CORR"]
    rr = wrows(co, ["system", "p_uv_given_key", "theft_share", "unlock_bypass"], a, lambda g: np.ones(len(g), bool), "UAR")
    pd.DataFrame(rr).to_csv(out / "corr_v2.csv", index=False)

    # ---------------- V05 / VT05 sensitivity (frozen policies, actual execution)
    rows, diffs = [], []
    for (cond, s), g in sens.groupby(["condition", "system"]):
        g = g[~g["online"].astype(bool)]
        sm = summarize(g)
        rows.append({"condition": cond, "system": s, **{f"{k}_{f}": sm[k][f] for k in ("UAR", "LDSR", "revocation_exposure")
                                                          for f in ("rate", "k", "n", "ci_low", "ci_high")},
                     "deferral": sm["deferral_all"]["rate"]})
    pd.DataFrame(rows).to_csv(out / "sensitivity_v2.csv", index=False)
    for cond, g in sens.groupby("condition"):
        g = g[~g["online"].astype(bool)]
        piv = g.pivot_table(index="case_id", columns="system", values="decision", aggfunc="first")
        t = g.drop_duplicates("case_id").set_index("case_id").loc[piv.index]
        if not {"PROPOSED", "B3F"} <= set(piv.columns):
            continue
        ap, ab = (piv["PROPOSED"] == "AUTHORIZED").to_numpy(), (piv["B3F"] == "AUTHORIZED").to_numpy()
        un = t["truth_unauthorized"].to_numpy(bool)
        st_ = np.zeros(len(t), int)
        dl = _paired(ap[~un], ab[~un], st_[~un], B, seed=7)
        du = _paired(ap[un], ab[un], st_[un], B, seed=8)
        diffs.append({"condition": cond, "LDSR_diff_pp": dl["effect_pp"], "LDSR_ci_low_pp": dl["ci95_low_pp"],
                      "LDSR_ci_high_pp": dl["ci95_high_pp"], "LDSR_p": dl["p_value"], "UAR_diff_pp": du["effect_pp"],
                      "UAR_ci_low_pp": du["ci95_low_pp"], "UAR_ci_high_pp": du["ci95_high_pp"], "UAR_p": du["p_value"],
                      "n_legit": int((~un).sum()), "n_unauth": int(un.sum())})
    dd = pd.DataFrame(diffs)
    if len(dd):
        dd["LDSR_p_holm"] = holm(dd["LDSR_p"].tolist())
        dd["UAR_p_holm"] = holm(dd["UAR_p"].tolist())
    dd.to_csv(out / "sensitivity_diff_v2.csv", index=False)

    # ---------------- V06 outage duration (confirm MIX test incl. online reference)
    m = cf[cf["set"] == "mix"]
    comp = lambda g: ((g["decision"] == "AUTHORIZED") & (g["handover_state"] == "COMPLETE")).to_numpy()
    rr = wrows(m, ["system", "outage_h"], a, lambda g: g["truth_unauthorized"].to_numpy(bool), "UAR")
    rr += wrows(m, ["system", "outage_h"], comp, lambda g: ~g["truth_unauthorized"].to_numpy(bool), "LDSR")
    pd.DataFrame(rr).to_csv(out / "outage_v2.csv", index=False)

    # ---------------- VT07 scenario matrix (real QR PNG)
    fam[["family", "system", "case_id", "decision", "reason", "fare_level", "handover_state", "sar_decisions", "sar_reasons",
         "fulfillments", "verdict", "verdict_detail", "expected_property", "transport"]].to_csv(out / "scenario_matrix_long.csv", index=False)
    log(f"[{stage}] v2 analysis written to {out}")
    return out
