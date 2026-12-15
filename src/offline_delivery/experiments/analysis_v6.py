"""Derived datasets for stage v6 (scenario evaluation, D-48). Reads results/raw/v6/, writes results/processed/v6/.

Classification rule (config v6.classification, fixed before the run): FARE - comparator, paired by case,
bootstrap 95 % CI; 'better' if the CI excludes 0 in FARE's favour and |diff| >= 1 pp, 'worse' symmetric,
otherwise 'similar'. Holm within each condition family.
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd
from scipy.stats import binomtest

from ..config import ROOT, load_config
from .analysis_v2 import _paired
from .metrics import wilson
from .statistics import holm, mcnemar_exact
from .v6 import SYSTEMS

HIGHER_IS_BETTER = {"LDSR": True, "honest_completion": True, "correct_adjudication": True}
PP = 1.0


def cp(k: int, n: int) -> dict:
    if n == 0:
        return {"k": 0, "n": 0, "rate": np.nan, "ci_low": np.nan, "ci_high": np.nan, "upper95_if_zero": np.nan}
    ci = binomtest(k, n).proportion_ci(0.95, method="exact")
    return {"k": int(k), "n": int(n), "rate": k / n, "ci_low": ci.low, "ci_high": ci.high,
            "upper95_if_zero": 1 - 0.05 ** (1 / n) if k == 0 else np.nan}


def classify(metric: str, d_pp: float, lo: float, hi: float) -> str:
    good = HIGHER_IS_BETTER.get(metric, False)
    fav = lo > 0 if good else hi < 0
    unf = hi < 0 if good else lo > 0
    if fav and abs(d_pp) >= PP:
        return "better"
    if unf and abs(d_pp) >= PP:
        return "worse"
    return "similar"


def family_of(cond: str) -> str:
    return cond.split("_")[0] if not cond.startswith("stolen") else "stolen_key"


def _masks(d: pd.DataFrame) -> dict[str, np.ndarray]:
    off = ~d["online"].astype(bool).to_numpy()
    un = d["truth_unauthorized"].astype(bool).to_numpy()
    rv = d["truth_revoked_unknown_offline"].astype(bool).to_numpy()
    return {"LDSR": off & ~un, "UAR": off & un, "revoked_acceptance": off & rv, "undetected_revoked_after_SAR": off & rv,
            "stolen_key_acceptance": off & (d["attack"] == "compromise").to_numpy()}


def _outcome(d: pd.DataFrame, metric: str) -> np.ndarray:
    a = (d["decision"] == "AUTHORIZED").to_numpy()
    if metric == "undetected_revoked_after_SAR":
        return a & (d["sar_final"] == "ACCEPTED").to_numpy()
    return a


def analyse_v6(stage: str = "v6", cfg: dict | None = None, log=print) -> dict:
    cfg = cfg or load_config()
    v6 = cfg["experiment_plan"]["v6"]
    B = cfg["experiment_plan"]["bootstrap_resamples"]
    raw, out = ROOT / "results" / "raw" / stage, ROOT / "results" / "processed" / stage
    out.mkdir(parents=True, exist_ok=True)
    comps = v6["classification"]["comparators"]
    summary = []

    # ---------------- A: end-to-end conditions
    tr = pd.read_json(raw / "trials_scenarios.jsonl", lines=True)
    rates, diffs = [], []
    seed = 600
    for cond, g in tr.groupby("condition", sort=False):
        piv = {s: g[g["system"] == s].set_index("case_id").sort_index() for s in SYSTEMS}
        base = piv["FARE"]
        M = _masks(base)
        metrics = ["LDSR", "UAR", "revoked_acceptance", "undetected_revoked_after_SAR"]
        if cond.startswith("stolen_key"):
            metrics = ["stolen_key_acceptance"]
        elif cond.startswith("attack_"):   # D-50: attempts of this attack only, not every unauthorized case in the set
            metrics = ["attack_success"]
            M["attack_success"] = ~base["online"].astype(bool).to_numpy() & (base["attack"] == cond[len("attack_"):]).to_numpy()
        elif cond == "normal":
            metrics = ["LDSR", "revoked_acceptance", "undetected_revoked_after_SAR"]
        for s in SYSTEMS:
            d = piv[s].loc[base.index]
            for m in metrics:
                k_, n_ = int((_outcome(d, m) & M[m]).sum()), int(M[m].sum())
                p, lo, hi = wilson(k_, n_)
                rates.append({"condition": cond, "family": family_of(cond), "system": s, "metric": m, "k": k_, "n": n_,
                              "rate": p, "ci_low": lo, "ci_high": hi})
            rates.append({"condition": cond, "family": family_of(cond), "system": s, "metric": "double_fulfilment",
                          "k": int((d["fulfillments"] > 1).sum()), "n": len(d), "rate": float((d["fulfillments"] > 1).mean()),
                          "ci_low": np.nan, "ci_high": np.nan})
        for m in metrics:
            if M[m].sum() < 30:
                continue
            a = _outcome(base, m)[M[m]]
            for c in comps:
                seed += 1
                b = _outcome(piv[c].loc[base.index], m)[M[m]]
                r = _paired(a, b, np.ones(len(a)), B, seed)
                diffs.append({"condition": cond, "family": family_of(cond), "metric": m, "comparator": c,
                              "FARE_rate": a.mean(), "comparator_rate": b.mean(), **r})
    rates = pd.DataFrame(rates)
    diffs = pd.DataFrame(diffs)
    diffs["p_holm"] = np.nan
    for _, idx in diffs.groupby("family").groups.items():
        diffs.loc[idx, "p_holm"] = holm(diffs.loc[idx, "p_value"].tolist())
    diffs["class"] = [classify(m, e, lo, hi) for m, e, lo, hi in
                      zip(diffs["metric"], diffs["effect_pp"], diffs["ci95_low_pp"], diffs["ci95_high_pp"])]
    rates.to_csv(out / "scenario_rates_v6.csv", index=False)
    diffs.to_csv(out / "scenario_diffs_v6.csv", index=False)
    # latency over completed deliveries only: a deferred attempt ends early and would make strict policies look fast
    done = tr[(tr["condition"] == "normal") & (tr["decision"] == "AUTHORIZED") & (tr["handover_state"] == "COMPLETE")]
    lat = done.groupby("system").agg(t_auth_ms=("t_auth_ms", "median"), t_total_ms=("t_total_ms", "median"),
                                     t_total_p95_ms=("t_total_ms", lambda x: float(np.percentile(x, 95))), n=("t_total_ms", "size")).reset_index()
    lat.to_csv(out / "latency_end_to_end_v6.csv", index=False)
    summary += [{"part": "A", "condition": r["condition"], "metric": r["metric"], "comparator": r["comparator"],
                 "diff_pp": r["effect_pp"], "ci_low_pp": r["ci95_low_pp"], "ci_high_pp": r["ci95_high_pp"], "p_holm": r["p_holm"],
                 "class": r["class"]} for r in diffs.to_dict("records")]

    # ---------------- B: delayed sync, every SAR mode (FARE deploys 'full')
    b = pd.read_csv(raw / "delayed_sync.csv")
    b["correct"] = b["decision"] == b["truth"]
    b["undetected"] = (b["truth"] == "DISPUTED") & (b["decision"] == "ACCEPTED")
    b["false_dispute"] = (b["truth"] == "ACCEPTED") & (b["decision"] != "ACCEPTED")
    brow = []
    for (dly, mode), g in b.groupby(["upload_delay_h", "sar_mode"]):
        for m, mask in (("correct_adjudication", np.ones(len(g), bool)), ("undetected_revoked_before_handover", (g["truth"] == "DISPUTED").to_numpy()),
                        ("false_dispute", (g["truth"] == "ACCEPTED").to_numpy())):
            col = {"correct_adjudication": "correct", "undetected_revoked_before_handover": "undetected", "false_dispute": "false_dispute"}[m]
            brow.append({"upload_delay_h": dly, "sar_mode": mode, "metric": m, **cp(int(g[col].to_numpy()[mask].sum()), int(mask.sum()))})
    pd.DataFrame(brow).to_csv(out / "delayed_sync_v6.csv", index=False)
    btests = []
    for dly, g in b.groupby("upload_delay_h"):
        full = g[g["sar_mode"] == "full"].set_index("i")["correct"]
        for mode in v6["sar_modes"]:
            if mode == "full":
                continue
            o = g[g["sar_mode"] == mode].set_index("i")["correct"].loc[full.index]
            n10, n01, p = mcnemar_exact(full.to_numpy(), o.to_numpy())
            btests.append({"upload_delay_h": dly, "comparator": mode, "full_correct": full.mean(), "comparator_correct": o.mean(),
                           "diff_pp": 100 * (full.mean() - o.mean()), "full_only": n10, "comparator_only": n01, "p_value": p})
    btests = pd.DataFrame(btests)
    btests["p_holm"] = holm(btests["p_value"].tolist())
    btests.to_csv(out / "delayed_sync_tests_v6.csv", index=False)
    summary += [{"part": "B", "condition": f"delayed_sync_{r.upload_delay_h}h", "metric": "correct_adjudication",
                 "comparator": f"SAR:{r.comparator}", "diff_pp": r.diff_pp, "p_holm": r.p_holm,
                 "class": "better" if r.p_holm < 0.05 and r.diff_pp >= PP else ("worse" if r.p_holm < 0.05 and r.diff_pp <= -PP else "similar")}
                for r in btests.itertuples()]

    # ---------------- C: conflicts and duplicates
    c = pd.read_csv(raw / "conflicts.csv")
    crow = []
    for r in c.itertuples():
        crow.append({"scenario": r.scenario, "sar_mode": r.sar_mode, "submissions": r.submissions, "metric": "double_fulfilment",
                     **cp(int(r.double_fulfilment_packages), int(r.packages)), "exactly_one": r.exactly_one})
    cdf = pd.DataFrame(crow)
    cdf.to_csv(out / "conflicts_v6.csv", index=False)
    ctests = []
    for scen, g in cdf.groupby("scenario"):
        full = g[g["sar_mode"] == "full"].iloc[0]
        for r in g[g["sar_mode"] != "full"].itertuples():   # independent servers -> Fisher exact
            ctests.append({"scenario": scen, "comparator": r.sar_mode, "full_rate": full["rate"], "comparator_rate": r.rate,
                           "diff_pp": 100 * (full["rate"] - r.rate), "p_value": _fisher(int(full["k"]), int(r.k), int(full["n"]))})
    ctests = pd.DataFrame(ctests)
    ctests["p_holm"] = holm(ctests["p_value"].tolist())
    ctests.to_csv(out / "conflicts_tests_v6.csv", index=False)
    summary += [{"part": "C", "condition": r.scenario, "metric": "double_fulfilment", "comparator": f"SAR:{r.comparator}",
                 "diff_pp": r.diff_pp, "p_holm": r.p_holm,
                 "class": "better" if r.p_holm < 0.05 and r.diff_pp <= -PP else ("worse" if r.p_holm < 0.05 and r.diff_pp >= PP else "similar")}
                for r in ctests.itertuples()]

    # ---------------- D: compromised courier, per system
    d = pd.read_csv(raw / "compromised_courier.csv")
    # D-49: an attack needs its handover to exist; instances the system deferred are not attack attempts
    err = d["error"].notna() if "error" in d else pd.Series(False, index=d.index)
    na = (d["attack"] != "honest") & (err | (d["authorized"] != True))  # noqa: E712
    d.groupby(["attack", "system"]).apply(lambda g: pd.Series({"instances": len(g), "not_applicable": int(na[g.index].sum()), "errors": int(err[g.index].sum())}),
                                          include_groups=False).reset_index().to_csv(out / "compromised_courier_applicability_v6.csv", index=False)
    d = d[~na]
    drow = []
    for (att, s), g in d.groupby(["attack", "system"]):
        drow.append({"attack": att, "system": s, "metric": "honest_completion" if att == "honest" else "forged_handover_acceptance",
                     "authorized_share": g["authorized"].mean(), **cp(int(g["accepted"].sum()), len(g))})
    ddf = pd.DataFrame(drow)
    ddf.to_csv(out / "compromised_courier_v6.csv", index=False)
    dt = []
    for att, g in d.groupby("attack"):
        f = g[g["system"] == "FARE"].set_index("case_id")["accepted"].astype(bool)
        for cmp_ in comps:
            o = g[g["system"] == cmp_].set_index("case_id")["accepted"].astype(bool).reindex(f.index)
            ok = o.notna()
            n10, n01, p = mcnemar_exact(f[ok].to_numpy(), o[ok].to_numpy(bool))
            dt.append({"attack": att, "comparator": cmp_, "FARE_rate": f[ok].mean(), "comparator_rate": o[ok].astype(bool).mean(),
                       "diff_pp": 100 * (f[ok].mean() - o[ok].astype(bool).mean()), "p_value": p, "n": int(ok.sum())})
    dt = pd.DataFrame(dt)
    dt["p_holm"] = holm(dt["p_value"].tolist())
    dt.to_csv(out / "compromised_courier_tests_v6.csv", index=False)
    for r in dt.itertuples():
        m = "honest_completion" if r.attack == "honest" else "forged_handover_acceptance"
        good = HIGHER_IS_BETTER.get(m, False)
        sig = r.p_holm < 0.05 and abs(r.diff_pp) >= PP
        cls = "similar" if not sig else ("better" if (r.diff_pp > 0) == good else "worse")
        summary.append({"part": "D", "condition": f"courier_{r.attack}", "metric": m, "comparator": r.comparator,
                        "diff_pp": r.diff_pp, "p_holm": r.p_holm, "class": cls})
    d_errors = int(err.sum())
    log(f"[{stage}] compromised courier: {int(na.sum())} instances not applicable (no handover to attack), of which {d_errors} raised in the harness")

    # ---------------- E, F
    crash = json.loads((raw / "crash_recovery.json").read_text(encoding="utf-8"))
    pd.DataFrame([{"mode": k, **v} for k, v in crash.items()]).to_csv(out / "crash_recovery_v6.csv", index=False)
    perf = pd.read_csv(raw / "sar_performance.csv")
    pf = perf.groupby(["sar_mode", "commit"]).agg(events_per_s=("events_per_s", "median"), events_per_s_min=("events_per_s", "min"),
                                                  events_per_s_max=("events_per_s", "max"), latency_p50_ms=("latency_p50_ms", "median"),
                                                  latency_p95_ms=("latency_p95_ms", "median"), latency_p99_ms=("latency_p99_ms", "median"),
                                                  storage_bytes_per_event=("storage_bytes_per_event", "median"), reps=("rep", "count")).reset_index()
    pf.to_csv(out / "sar_performance_v6.csv", index=False)
    rec = d[(d["attack"] == "honest") & d["upload_bytes"].notna()].groupby("system")["upload_bytes"].median().reset_index()
    rec.to_csv(out / "record_bytes_v6.csv", index=False)

    sm = pd.DataFrame(summary)
    sm["class_after_holm"] = np.where(sm["p_holm"] < 0.05, sm["class"], "similar")   # stricter companion to the fixed rule
    sm.to_csv(out / "classification_summary_v6.csv", index=False)
    counts = sm.groupby(["part", "class"]).size().unstack(fill_value=0)
    counts.to_csv(out / "classification_counts_v6.csv")
    log(f"[{stage}] analysis: {len(diffs)} paired comparisons (A); classification counts:\n{counts}")
    return {"comparisons": len(sm), "d_errors": d_errors}


def _fisher(k1: int, k2: int, n: int) -> float:
    from scipy.stats import fisher_exact
    return float(fisher_exact([[k1, n - k1], [k2, n - k2]])[1])
