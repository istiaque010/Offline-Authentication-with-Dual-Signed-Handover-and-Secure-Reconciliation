"""Analysis of stages v7a and v7b. Reads results/raw/<stage>, writes results/processed/<stage>.

Decision labels are symmetric and fixed in the Study 3 plan: a difference needs Holm p < 0.05 and at least 1 pp;
"no difference detected" needs both one-sided upper bounds at or below 0.1 %, or a 95 % interval inside +/-1 pp.
"""
from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import beta

from ..config import ROOT
from .oracle_v7b import evaluate
from .statistics import holm, mcnemar_exact, paired_bootstrap_diff
from .v7b_histories import oracle_view

SEMANTICS = ("S1", "S2", "S3")
FLAG_DECISION = {"refused": "REJECTED", "evidence_gap": "REJECTED", "incident": "DISPUTED", "review": "DISPUTED"}


def cp(k: int, n: int, level: float = 0.95) -> tuple[float, float]:
    if n == 0:
        return float("nan"), float("nan")
    a = (1 - level) / 2
    return (0.0 if k == 0 else float(beta.ppf(a, k, n - k + 1)), 1.0 if k == n else float(beta.ppf(1 - a, k + 1, n - k)))


def upper(k: int, n: int) -> float:
    return 1.0 if k == n else float(beta.ppf(0.95, k + 1, n - k)) if n else float("nan")


def label(p_holm: float, diff: float, ua: float, ub: float, lo: float, hi: float) -> str:
    if p_holm < 0.05 and abs(diff) >= 0.01:
        return "difference demonstrated"
    if (ua <= 0.001 and ub <= 0.001) or (lo >= -0.01 and hi <= 0.01):
        return "no difference detected"
    return "inconclusive"


def compare(a: np.ndarray, b: np.ndarray, strata: np.ndarray, B: int) -> dict:
    n01, n10, p = mcnemar_exact(a, b)
    res = paired_bootstrap_diff(a.astype(float), b.astype(float), strata, B)
    lo, hi = (res[1], res[2]) if len(res) >= 3 else res[1]
    return {"n": len(a), "rate_a": float(a.mean()), "rate_b": float(b.mean()), "diff": float(a.mean() - b.mean()),
            "ci_lo": float(lo), "ci_hi": float(hi), "p": float(p), "discordant_a_only": int(n01), "discordant_b_only": int(n10)}


# ------------------------------------------------------------------ v7a
def analyse_v7a(study: dict, stage: str = "v7a") -> dict:
    raw, proc = ROOT / "results" / "raw" / stage, ROOT / "results" / "processed" / stage
    proc.mkdir(parents=True, exist_ok=True)
    plan = study["v7a"]
    df = pd.read_csv(raw / "attacks.csv")
    excl = df[df.get("excluded", False) == True].groupby("attack").size().to_dict()  # noqa: E712
    d = df[df["arm"].notna() & ~(df.get("not_applicable", False) == True)].copy()  # noqa: E712
    d["accepted"] = d["accepted"].astype(bool)
    d["success"] = np.where(d["attack"] == "X3", d["fulfillment_actions"] > 1, d["accepted"])
    rates = []
    for (a, arm, cond), g in d.groupby(["attack", "arm", "condition"]):
        k, n = int(g["success"].sum()), len(g)
        lo, hi = cp(k, n)
        rates.append({"attack": a, "arm": arm, "condition": cond, "successes": k, "n": n, "rate": k / n, "ci_lo": lo, "ci_hi": hi,
                      "upper_95": upper(k, n), "top_reason": g["reason"].mode().iat[0]})
    rates = pd.DataFrame(rates)
    rates.to_csv(proc / "attack_rates.csv", index=False)
    pairs = [("D", "R"), ("D", "C")]
    rows = []
    B = study["statistics"]["bootstrap_resamples"]
    fam = [("primary", "U-S", a) for a in plan["holm_attacks"] + plan["holm_faults"]] + [("secondary", "U-T", a) for a in ("S4", "P3")]
    for family, cond, a in fam:
        for x, y in pairs:
            if a in plan["holm_faults"] and y == "C" and False:
                continue
            g = d[(d.attack == a) & (d.condition == cond)]
            gx, gy = g[g.arm == x].set_index("case_id"), g[g.arm == y].set_index("case_id")
            ids = gx.index.intersection(gy.index)
            if len(ids) == 0:
                continue
            xs, ys = gx.loc[ids, "success"].to_numpy(bool), gy.loc[ids, "success"].to_numpy(bool)
            c = compare(xs, ys, np.zeros(len(ids), dtype=int), B)
            c.update(family=family, condition=cond, attack=a, comparison=f"{x}-{y}", upper_a=upper(int(xs.sum()), len(xs)), upper_b=upper(int(ys.sum()), len(ys)))
            rows.append(c)
    comp = pd.DataFrame(rows)
    for fname in comp.family.unique():
        m = comp.family == fname
        comp.loc[m, "p_holm"] = holm(comp.loc[m, "p"].tolist())
    comp["label"] = [label(r.p_holm, r["diff"], r.upper_a, r.upper_b, r.ci_lo, r.ci_hi) for _, r in comp.iterrows()]
    comp.to_csv(proc / "comparisons.csv", index=False)
    at = pd.read_csv(raw / "attribution.csv")
    summ = at.groupby(["truth", "arm", "view"]).agg(n=("arm", "size"), false_recipient=("false_recipient", "sum"), false_courier=("false_courier", "sum"),
                                                   missed_recipient=("missed_recipient", "sum"), missed_courier=("missed_courier", "sum")).reset_index()
    summ.to_csv(proc / "attribution_summary.csv", index=False)
    ov = pd.read_csv(raw / "overhead.csv").groupby(["arm", "operation"]).median_ms.agg(["median", lambda s: s.quantile(.75) - s.quantile(.25)]).reset_index()
    ov.columns = ["arm", "operation", "median_ms", "iqr_ms"]
    ov.to_csv(proc / "overhead_summary.csv", index=False)
    h0 = d[(d.attack == "H0") & (d.condition == "U-S")].groupby("arm").agg(upload_bytes=("upload_bytes", "median"), completion=("accepted", "mean"), n=("accepted", "size")).reset_index()
    h0.to_csv(proc / "honest_control.csv", index=False)
    out = {"excluded_by_attack": {k: int(v) for k, v in excl.items()}, "instances": len(d)}
    (proc / "summary.json").write_text(json.dumps(out, indent=2))
    return out


# ------------------------------------------------------------------ v7b
def judge(h: dict, r: dict, semantics: str) -> dict:
    e = evaluate(oracle_view(h), semantics)
    exp, flag = e["expected_fulfilled"], e["expected_flag"]
    got, dec = r["fulfilled"], r["decisions"]
    vals = list(dec.values())
    out = {"class": e["class"], "decidable": e["decidable"], "incorrect_acceptance": exp is None and got is not None,
           "missed_fulfillment": exp is not None and got is None,
           "incorrect_rejection": (exp is not None and dec.get(exp) == "REJECTED") or (flag == "incident" and "REJECTED" in vals and "DISPUTED" not in vals),
           "false_dispute": exp is not None and flag is None and "DISPUTED" in vals,
           "attribution_error": exp is not None and got is not None and got != exp,
           "double_fulfillment": r["actions"] > 1,
           "flag_mismatch": exp is None and flag in FLAG_DECISION and FLAG_DECISION[flag] not in vals}
    return out


def score(hs: dict, rows: list[dict]) -> pd.DataFrame:
    out = []
    for r in rows:
        if r["order"] != 0:
            continue
        for sem in SEMANTICS:
            out.append({"history_id": r["history_id"], "stratum": r["stratum"], "design": r["design"], "semantics": sem,
                        **judge(hs[r["history_id"]], r, sem)})
    return pd.DataFrame(out)


METRICS = ["incorrect_acceptance", "incorrect_rejection", "false_dispute", "missed_fulfillment", "attribution_error", "double_fulfillment", "flag_mismatch"]


def analyse_v7b(study: dict, stage: str = "v7b") -> dict:
    raw, proc = ROOT / "results" / "raw" / stage, ROOT / "results" / "processed" / stage
    proc.mkdir(parents=True, exist_ok=True)
    plan = study["v7b"]
    hs = {h["history_id"]: h for h in json.loads((raw / "histories.json").read_text())}
    rows = [json.loads(line) for line in open(raw / "decisions.jsonl", encoding="utf-8")]
    sc = score(hs, rows)
    dec = sc[sc.decidable]
    tot = []
    for (sem, des), g in dec.groupby(["semantics", "design"]):
        for m in METRICS:
            k, n = int(g[m].sum()), len(g)
            lo, hi = cp(k, n)
            tot.append({"semantics": sem, "design": des, "metric": m, "errors": k, "n": n, "rate": k / n, "ci_lo": lo, "ci_hi": hi, "upper_95": upper(k, n)})
    pd.DataFrame(tot).to_csv(proc / "metrics_total.csv", index=False)
    strat = dec.groupby(["semantics", "stratum", "design"])[METRICS].agg("sum").reset_index()
    strat = strat.merge(dec.groupby(["semantics", "stratum", "design"]).size().rename("n").reset_index())
    strat.to_csv(proc / "metrics_by_stratum.csv", index=False)
    und = sc[~sc.decidable & (sc.semantics == "S1")].groupby(["class", "design"]).agg(n=("design", "size"), fulfilled=("incorrect_acceptance", "sum")).reset_index()
    und.to_csv(proc / "undecidable.csv", index=False)
    B = study["statistics"]["bootstrap_resamples"]
    cmp_rows = []
    for sem in SEMANTICS:
        g = dec[dec.semantics == sem]
        sar = g[g.design == "SAR"].set_index("history_id")
        for alt in [x for x in plan["designs"] if x != "SAR"]:
            a = g[g.design == alt].set_index("history_id")
            ids = sar.index.intersection(a.index)
            for m in plan["primary_metrics"]:
                xs, ys = sar.loc[ids, m].to_numpy(bool), a.loc[ids, m].to_numpy(bool)
                c = compare(xs, ys, sar.loc[ids, "stratum"].astype("category").cat.codes.to_numpy(), B)
                c.update(semantics=sem, comparison=f"SAR-{alt}", metric=m, upper_a=upper(int(xs.sum()), len(xs)), upper_b=upper(int(ys.sum()), len(ys)))
                cmp_rows.append(c)
    comp = pd.DataFrame(cmp_rows)
    for sem in SEMANTICS:
        m = comp.semantics == sem
        comp.loc[m, "p_holm"] = holm(comp.loc[m, "p"].tolist())
    comp["label"] = [label(r.p_holm, r["diff"], r.upper_a, r.upper_b, r.ci_lo, r.ci_hi) for _, r in comp.iterrows()]
    comp.to_csv(proc / "comparisons.csv", index=False)
    # order sensitivity on the replayed strata
    frame = pd.DataFrame([{k: r[k] for k in ("history_id", "stratum", "design", "order", "fulfilled")} for r in rows if r["stratum"] in plan["order_strata"]])
    amb = frame.fillna("none").groupby(["stratum", "design", "history_id"]).fulfilled.nunique().gt(1).groupby(["stratum", "design"]).agg(["sum", "size"]).reset_index()
    amb.columns = ["stratum", "design", "order_sensitive", "n"]
    amb.to_csv(proc / "order_sensitivity.csv", index=False)
    crash = pd.DataFrame(json.loads((raw / "crash.json").read_text()))
    crash.to_csv(proc / "crash_recovery.csv", index=False)
    return {"histories": len(hs), "decidable_per_design": int(len(dec[(dec.semantics == "S1") & (dec.design == "SAR")]))}
