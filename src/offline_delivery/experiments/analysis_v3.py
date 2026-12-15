"""Derived datasets for stage v3 (one processed CSV per v0.3 figure/table).

Reads only results/raw/<stage>/ and calibration.json; writes results/processed/<stage>/.
Primary-cell test metrics come from the confirmatory EXECUTION; other cells and the
pre-specified variants are evaluated by decision replay of the explore evidence (exact, D-15).
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from ..config import ROOT, load_config
from . import calibration_v2 as cv2
from . import calibration_v3 as cv3
from .analysis_v2 import _load, _paired, _vexp
from .calibration import b3f_params
from .metrics import rate, summarize, wilson
from .replay import AUTH, DEF, Replayer
from .statistics import holm
from .v3 import EXPLORE_SYSTEMS, LABELS, specs

ORDER = {s: i for i, s in enumerate(LABELS)}
SETS = ("mix", "rev", "kc")


def _kc_mask(d: pd.DataFrame) -> np.ndarray:
    return (d["attack"].to_numpy() == "compromise") & ~d["online"].to_numpy(bool)


def analyse_v3(stage: str = "v3", cfg: dict | None = None, log=print):
    cfg = cfg or load_config()
    plan, v3 = cfg["experiment_plan"], cfg["experiment_plan"]["v3"]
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
    off = lambda g: g[~g["online"].astype(bool)]

    # ---------------- metrics: confirmatory test execution, every system
    rows = []
    for s, g in cf.groupby("system"):
        mix, rv, kc = (off(g[g["set"] == k]) for k in SETS)
        sm, sr = summarize(mix), summarize(rv)
        for k in ("UAR", "LDSR", "deferral_legit"):
            rows.append({"system": s, "metric": k, "population": "MIX test (operational)", **sm[k]})
        rows.append({"system": s, "metric": "revocation_exposure", "population": "REV test (enriched)", **sr["revocation_exposure"]})
        a = (rv["decision"] == "AUTHORIZED").to_numpy()
        rows.append({"system": s, "metric": "value_weighted_exposure", "population": "REV test (enriched)", "rate": _vexp(a, rv),
                     "k": np.nan, "n": int(rv["truth_revoked_unknown_offline"].sum()), "ci_low": np.nan, "ci_high": np.nan})
        kca = kc[kc["attack"] == "compromise"]
        rows.append({"system": s, "metric": "key_compromise_acceptance", "population": "KC test (all devices)",
                     **rate((kca["decision"] == "AUTHORIZED").to_numpy(), np.ones(len(kca), bool))})
        for dev, gd in kca.groupby("device_class"):
            rows.append({"system": s, "metric": "key_compromise_acceptance", "population": f"KC test ({dev} devices)",
                         **rate((gd["decision"] == "AUTHORIZED").to_numpy(), np.ones(len(gd), bool))})
        lg = mix[~mix["truth_unauthorized"].astype(bool)]
        for dev, gd in lg.groupby("device_class"):
            rows.append({"system": s, "metric": "LDSR", "population": f"MIX test ({dev} devices)",
                         **rate((gd["decision"] == "AUTHORIZED").to_numpy(), np.ones(len(gd), bool))})
    met = pd.DataFrame(rows)
    met["o"] = met["system"].map(ORDER)
    met.sort_values(["o", "metric", "population"]).drop(columns="o").to_csv(out / "metrics_v3.csv", index=False)

    # test explore evidence (replay basis for non-executed points)
    tst = {k: {s: ex[(ex["set"] == k) & (ex["system"] == s) & (ex["split"] == "test")].sort_values("case_id").reset_index(drop=True)
               for s in EXPLORE_SYSTEMS} for k in SETS}
    rp = {k: {s: Replayer(d, cfg) for s, d in v.items()} for k, v in tst.items()}
    T = {k: tst[k]["PROPOSED"] for k in SETS}
    o, u = ~T["mix"]["online"].to_numpy(bool), T["mix"]["truth_unauthorized"].to_numpy(bool)
    lg, ua = o & ~u, o & u
    rmask = ~T["rev"]["online"].to_numpy(bool) & T["rev"]["truth_revoked_unknown_offline"].to_numpy(bool)
    kmask = _kc_mask(T["kc"])
    kuv = kmask & T["kc"]["has_uv"].fillna(False).to_numpy(bool)
    strata = {k: T[k]["seed"].to_numpy() for k in SETS}

    def evaluate(method: str, sel: dict) -> dict:
        dec = {}
        for k in SETS:
            if method == "B3":
                dec[k] = rp[k]["B3"].baseline(True, sel["max_age_s"])
            elif method == "B3F":
                dec[k] = rp[k]["PROPOSED"].proposed(b3f_params(cfg, sel["max_age_s"], sel["rule"]))
            else:
                dec[k] = rp[k]["PROPOSED"].proposed(cv3.params_of(sel) if "assurance_floor" in sel else cv2.params_of(sel))
        a = {k: dec[k] == AUTH for k in SETS}
        cnt = lambda x, m: (int(x[m].sum()), int(m.sum()))
        ld, uu, ee, kk = cnt(a["mix"], lg), cnt(a["mix"], ua), cnt(a["rev"], rmask), cnt(a["kc"], kmask)
        return {"UAR": uu[0] / uu[1], "LDSR": ld[0] / ld[1], "deferral": float((dec["mix"] == DEF)[o].mean()),
                "EXP": ee[0] / ee[1] if ee[1] else np.nan, "EXP_value": _vexp(a["rev"], T["rev"]),
                "KC": kk[0] / kk[1] if kk[1] else np.nan,
                "KC_uv": a["kc"][kuv].mean(), "KC_software": a["kc"][kmask & ~kuv].mean(),
                "LDSR_ci": wilson(*ld)[1:], "EXP_ci": wilson(*ee)[1:], "UAR_ci": wilson(*uu)[1:], "KC_ci": wilson(*kk)[1:],
                "_a": a}

    def ci_cols(e):
        return {f"{m}_ci_{b}": e[f"{m}_ci"][i] for m in ("LDSR", "UAR", "EXP", "KC") for i, b in enumerate(("low", "high"))}

    # ---------------- trade-off: every calibrated cell, test replay
    rows, auths = [], {}
    for c in calib["cells"]:
        tau, eps, kappa = map(float, c.split("|"))
        for method, key in (("PROPOSED", "proposed"), ("B3F", "b3f"), ("B3", "b3")):
            sel = calib[key][c]
            if not sel.get("feasible"):
                rows.append({"tau": tau, "eps": eps, "kappa": kappa, "system": method, "feasible": False})
                continue
            e = evaluate(method, sel)
            auths[(c, method)] = e
            rows.append({"tau": tau, "eps": eps, "kappa": kappa, "system": method, "feasible": True,
                         "config": json.dumps({k: sel.get(k) for k in ("assurance_floor", "weights", "max_age_s", "step_up",
                                                                       "defer", "rule") if k in sel}),
                         **{k: e[k] for k in ("UAR", "LDSR", "deferral", "EXP", "EXP_value", "KC", "KC_uv", "KC_software")},
                         **ci_cols(e), **{f"val_{k}": sel.get(f"val_{k}") for k in ("UAR", "EXP", "KC", "LDSR")}})
    for name, key in (("PROPOSED_v02", "v02"), ("B3F_v02", "b3f_v02")):
        e = evaluate("B3F" if key == "b3f_v02" else "PROPOSED", calib[key])
        auths[("v02", name)] = e
        rows.append({"tau": calib[key].get("tau", 0.05), "eps": calib[key].get("eps", 0.1), "kappa": np.nan, "system": name,
                     "feasible": True, **{k: e[k] for k in ("UAR", "LDSR", "deferral", "EXP", "EXP_value", "KC", "KC_uv", "KC_software")},
                     **ci_cols(e)})
    pd.DataFrame(rows).to_csv(out / "tradeoff_v3.csv", index=False)

    # ---------------- confirmatory H1-H4 (executed decisions, Holm)
    conf = {s: cf[cf["system"] == s].set_index(["set", "case_id"]) for s in cf["system"].unique()}

    def actual(s, k):
        return (conf[s].loc[k].loc[T[k]["case_id"], "decision"] == "AUTHORIZED").to_numpy()

    tests = []
    if {"PROPOSED", "PROPOSED_v02", "B3F"} <= set(conf):
        P = {k: actual("PROPOSED", k) for k in ("mix", "kc")}
        V = {k: actual("PROPOSED_v02", k) for k in ("mix", "kc")}
        F = {k: actual("B3F", k) for k in ("mix", "kc")}
        spec = [("H1 (primary security)", "KC acceptance PROPOSED - PROPOSED_v02", "kc", kmask, P, V, 11),
                ("H2 (primary comparator)", "LDSR PROPOSED - B3F", "mix", lg, P, F, 12),
                ("H3 (availability cost)", "LDSR PROPOSED - PROPOSED_v02", "mix", lg, P, V, 13),
                ("H4", "KC acceptance PROPOSED - B3F", "kc", kmask, P, F, 14)]
        for hyp, comp, k, m, A, C, seed in spec:
            tests.append({"hypothesis": hyp, "family": "confirmatory", "comparison": comp, "cell": prim,
                          "basis": f"confirmatory execution, {k.upper()} test", "PROPOSED_rate": A[k][m].mean(),
                          "comparator_rate": C[k][m].mean(), **_paired(A[k][m], C[k][m], strata[k][m], B, seed=seed)})
    for r_, pa in zip(tests, holm([x["p_value"] for x in tests])):
        r_["p_holm"] = pa
    # secondary: other cells, PROPOSED - B3F (LDSR and KC acceptance), replay
    sec = []
    for c in calib["cells"]:
        if c == prim or (c, "PROPOSED") not in auths or (c, "B3F") not in auths:
            continue
        A, C = auths[(c, "PROPOSED")]["_a"], auths[(c, "B3F")]["_a"]
        sec.append({"hypothesis": "S", "family": "secondary (other cells, replay)", "comparison": "LDSR PROPOSED - B3F", "cell": c,
                    "basis": "replay, MIX test", "PROPOSED_rate": A["mix"][lg].mean(), "comparator_rate": C["mix"][lg].mean(),
                    **_paired(A["mix"][lg], C["mix"][lg], strata["mix"][lg], B, seed=15)})
        sec.append({"hypothesis": "S", "family": "secondary (other cells, replay)", "comparison": "KC acceptance PROPOSED - B3F",
                    "cell": c, "basis": "replay, KC test", "PROPOSED_rate": A["kc"][kmask].mean(),
                    "comparator_rate": C["kc"][kmask].mean(), **_paired(A["kc"][kmask], C["kc"][kmask], strata["kc"][kmask], B, seed=16)})
    for r_, pa in zip(sec, holm([x["p_value"] for x in sec])):
        r_["p_holm"] = pa
    pd.DataFrame(tests + sec).to_csv(out / "hypothesis_tests_v3.csv", index=False)

    # ---------------- variants at the primary cell (each calibrated; test replay), Holm within family
    rows = []
    base = evaluate("PROPOSED", calib["variants"]["v0.3 (floor calibrated, 4 features)"]) \
        if calib["proposed"][prim].get("feasible") else None
    for name, sel in calib["variants"].items():
        if not sel.get("feasible", True) or "weights" not in sel:
            rows.append({"variant": name, "feasible": False})
            continue
        e = evaluate("PROPOSED", sel)
        row = {"variant": name, "feasible": True, "assurance_floor": sel.get("assurance_floor", "none"),
               "weights": json.dumps(sel["weights"]), "max_age_s": sel["max_age_s"], "step_up": sel["step_up"],
               "defer": sel["defer"], "w_stale_value": (sel["weights"] + [0] * 5)[4],
               **{f"test_{k}": e[k] for k in ("UAR", "LDSR", "EXP", "KC", "KC_uv", "KC_software")}, **ci_cols(e)}
        if base is not None and name != "v0.3 (floor calibrated, 4 features)":
            d = _paired(e["_a"]["mix"][lg], base["_a"]["mix"][lg], strata["mix"][lg], B, seed=17)
            k = _paired(e["_a"]["kc"][kmask], base["_a"]["kc"][kmask], strata["kc"][kmask], B, seed=18)
            row.update(LDSR_diff_vs_v03_pp=d["effect_pp"], LDSR_ci_low_pp=d["ci95_low_pp"], LDSR_ci_high_pp=d["ci95_high_pp"],
                       LDSR_p=d["p_value"], KC_diff_vs_v03_pp=k["effect_pp"], KC_ci_low_pp=k["ci95_low_pp"],
                       KC_ci_high_pp=k["ci95_high_pp"], KC_p=k["p_value"])
        rows.append(row)
    vt = pd.DataFrame(rows)
    if "LDSR_p" in vt:
        m = vt["LDSR_p"].notna()
        vt.loc[m, "LDSR_p_holm"] = holm(vt.loc[m, "LDSR_p"].tolist())
        vt.loc[m, "KC_p_holm"] = holm(vt.loc[m, "KC_p"].tolist())
    vt.to_csv(out / "variants_v3.csv", index=False)
    # D-36 rule for the staleness x value feature
    fv = vt[vt["variant"] == "with staleness x value (5 features)"]
    if len(fv) and fv["feasible"].iloc[0]:
        r0 = fv.iloc[0]
        keep = bool(r0["w_stale_value"] > 0 and r0.get("LDSR_diff_vs_v03_pp", 0) > 0 and r0.get("LDSR_p_holm", 1) < 0.05)
        rule = {"w_stale_value_selected": float(r0["w_stale_value"]), "LDSR_diff_pp": r0.get("LDSR_diff_vs_v03_pp"),
                "LDSR_p_holm": r0.get("LDSR_p_holm"), "keep_in_claimed_model": keep, "rule": v3["stale_value_rule"]}
    else:
        rule = {"keep_in_claimed_model": False, "note": "5-feature variant infeasible", "rule": v3["stale_value_rule"]}
    (out / "stale_value_decision.json").write_text(json.dumps(rule, indent=2, default=float))

    # ---------------- designed sets (executed): CORR and F04
    a = lambda g: (g["decision"] == "AUTHORIZED").to_numpy()

    def wrows(df, by, num, den, metric):
        rr = []
        for key, g in df.groupby(by):
            key = key if isinstance(key, tuple) else (key,)
            rr.append({**dict(zip(by, key)), "metric": metric, **rate(num(g), den(g))})
        return rr

    co = des[des["family"] == "CORR"]
    pd.DataFrame(wrows(co, ["system", "p_uv_given_key", "theft_share", "unlock_bypass"], a,
                       lambda g: np.ones(len(g), bool), "UAR")).to_csv(out / "corr_v3.csv", index=False)
    f4 = des[des["family"] == "F04"].copy()
    f4["status_age_min"] = (f4["true_status_age_s"] // 60).astype(int)
    rr = wrows(f4, ["system", "status_age_min"], a, lambda g: g["truth_revoked_unknown_offline"].to_numpy(bool), "revocation_exposure")
    rr += wrows(f4, ["system", "status_age_min"], a, lambda g: ~g["truth_unauthorized"].to_numpy(bool), "LDSR_authorized")
    pd.DataFrame(rr).to_csv(out / "f04_v3.csv", index=False)

    # ---------------- outage duration: MIX test (executed) by outage, and sensitivity conditions
    m = cf[cf["set"] == "mix"]
    comp = lambda g: ((g["decision"] == "AUTHORIZED") & (g["handover_state"] == "COMPLETE")).to_numpy()
    rr = wrows(m, ["system", "outage_h"], a, lambda g: g["truth_unauthorized"].to_numpy(bool), "UAR")
    rr += wrows(m, ["system", "outage_h"], comp, lambda g: ~g["truth_unauthorized"].to_numpy(bool), "LDSR")
    k_ = cf[cf["set"] == "kc"]
    rr += wrows(k_, ["system", "outage_h"], a, lambda g: (g["attack"] == "compromise").to_numpy(), "KC")
    pd.DataFrame(rr).to_csv(out / "outage_v3.csv", index=False)

    rows, diffs = [], []
    for (cond, s), g in sens.groupby(["condition", "system"]):
        g = off(g)
        sm = summarize(g)
        rows.append({"condition": cond, "system": s, **{f"{k}_{f}": sm[k][f] for k in ("UAR", "LDSR", "revocation_exposure")
                                                          for f in ("rate", "k", "n", "ci_low", "ci_high")},
                     "deferral": sm["deferral_all"]["rate"]})
    pd.DataFrame(rows).to_csv(out / "sensitivity_v3.csv", index=False)
    for cond, g in sens.groupby("condition"):
        g = off(g)
        piv = g.pivot_table(index="case_id", columns="system", values="decision", aggfunc="first")
        t = g.drop_duplicates("case_id").set_index("case_id").loc[piv.index]
        un = t["truth_unauthorized"].to_numpy(bool)
        st_ = np.zeros(len(t), int)
        for comp_ in ("B3F", "PROPOSED_v02"):
            if not {"PROPOSED", comp_} <= set(piv.columns):
                continue
            ap, ab = (piv["PROPOSED"] == "AUTHORIZED").to_numpy(), (piv[comp_] == "AUTHORIZED").to_numpy()
            dl, du = _paired(ap[~un], ab[~un], st_[~un], B, seed=19), _paired(ap[un], ab[un], st_[un], B, seed=20)
            diffs.append({"condition": cond, "comparator": comp_, "LDSR_diff_pp": dl["effect_pp"], "LDSR_ci_low_pp": dl["ci95_low_pp"],
                          "LDSR_ci_high_pp": dl["ci95_high_pp"], "LDSR_p": dl["p_value"], "UAR_diff_pp": du["effect_pp"],
                          "UAR_ci_low_pp": du["ci95_low_pp"], "UAR_ci_high_pp": du["ci95_high_pp"], "UAR_p": du["p_value"],
                          "n_legit": int((~un).sum()), "n_unauth": int(un.sum())})
    dd = pd.DataFrame(diffs)
    for comp_, g in dd.groupby("comparator") if len(dd) else []:
        dd.loc[g.index, "LDSR_p_holm"] = holm(g["LDSR_p"].tolist())
        dd.loc[g.index, "UAR_p_holm"] = holm(g["UAR_p"].tolist())
    dd.to_csv(out / "sensitivity_diff_v3.csv", index=False)

    fam[["family", "system", "case_id", "decision", "reason", "fare_level", "handover_state", "sar_decisions", "sar_reasons",
         "fulfillments", "verdict", "verdict_detail", "expected_property", "transport"]].to_csv(out / "scenario_matrix_long.csv", index=False)
    log(f"[{stage}] v3 analysis written to {out}")
    return out
