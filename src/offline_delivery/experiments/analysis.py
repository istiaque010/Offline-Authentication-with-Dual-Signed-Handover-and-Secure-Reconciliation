"""Derive processed datasets (one source CSV per figure/table) from raw stage artifacts.

Every function reads only results/raw/<stage>/ (+ calibration.json) and writes
results/processed/<stage>/<artifact>.csv. Nothing here invents values.
"""
from __future__ import annotations

import json
import platform
import sys
from dataclasses import asdict
from importlib import metadata
from pathlib import Path

import numpy as np
import pandas as pd

from ..baselines.proposed import all_profiles
from ..config import ROOT, load_config
from . import calibration as cal
from .metrics import flat, rate, summarize, wilson
from .replay import AUTH, DEF, REJ, ProposedParams, Replayer
from .statistics import holm, mcnemar_exact, paired_bootstrap_diff

SYSTEMS = ["B1", "B2", "B3", "PROPOSED"]


def _load(stage: str, name: str) -> pd.DataFrame:
    p = ROOT / "results" / "raw" / stage / name
    return pd.read_json(p, lines=True) if p.suffix == ".jsonl" else pd.read_csv(p)


def _params(c: dict) -> ProposedParams:
    return ProposedParams(tuple(c["weights"]), c["step_up"], c["defer"], c["max_age_s"], c["step_up_floor_krw"],
                          c.get("step_up_enabled", True))


def _wilson_rows(df, group_cols, num_mask, den_mask, metric):
    rows = []
    for key, g in df.groupby(group_cols):
        key = key if isinstance(key, tuple) else (key,)
        r = rate(num_mask(g), den_mask(g))
        rows.append({**dict(zip(group_cols, key)), "metric": metric, **r})
    return rows


def analyse(stage: str, cfg: dict | None = None, bench: dict | None = None, log=print) -> Path:
    cfg = cfg or load_config()
    plan = cfg["experiment_plan"]
    out = ROOT / "results" / "processed" / stage
    out.mkdir(parents=True, exist_ok=True)
    calib = json.loads((out / "calibration.json").read_text(encoding="utf-8"))
    tp = str(plan["tau_primary"])
    pc, bc = calib["proposed"][tp], calib["b3"][tp]
    ex = _load(stage, "trials_explore.jsonl")
    cf = _load(stage, "trials_confirm.jsonl")
    off = cf[~cf["online"].astype(bool)]

    # ---------------- metrics.csv / confidence_intervals.csv (confirmatory test, offline attempts)
    mrows, ci = [], []
    for s in SYSTEMS:
        sm = summarize(off[off["system"] == s])
        mrows.append({"system": s, "split": "test", "n_attempts": int((off["system"] == s).sum()), **flat(sm)})
        for k, v in sm.items():
            ci.append({"system": s, "metric": k, **v})
    pd.DataFrame(mrows).to_csv(out / "metrics.csv", index=False)
    pd.DataFrame(ci).to_csv(out / "confidence_intervals.csv", index=False)

    # ---------------- F01 / F02 by outage duration (incl. online reference at 0 h)
    a = lambda g: (g["decision"] == "AUTHORIZED").to_numpy()
    comp = lambda g: ((g["decision"] == "AUTHORIZED") & (g["handover_state"] == "COMPLETE")).to_numpy()
    un = lambda g: g["truth_unauthorized"].to_numpy(bool)
    rows = _wilson_rows(cf, ["system", "outage_h"], a, un, "UAR")
    rows += _wilson_rows(cf, ["system", "outage_h"], comp, lambda g: ~un(g), "LDSR")
    pd.DataFrame(rows).to_csv(out / "f01_f02_by_outage.csv", index=False)

    # ---------------- F03 frontier on held-out TEST via replay of explore evidence
    fr = []
    tst = {s: ex[(ex["system"] == s) & (ex["split"] == "test")].reset_index(drop=True) for s in SYSTEMS}
    for s in SYSTEMS:
        d = tst[s]
        o = ~d["online"].to_numpy(bool)
        u = d["truth_unauthorized"].to_numpy(bool)
        rp = Replayer(d, cfg)
        if s in ("B1", "B2"):
            dec = rp.baseline(s == "B2", None)
            fr.append({"system": s, "param": "fixed", "UAR": (dec == AUTH)[u & o].mean(), "LDSR": (dec == AUTH)[~u & o].mean(),
                       "deferral": (dec == DEF)[o].mean(), "selected": True})
        elif s == "B3":
            for age in cal.b3_grid_s(cfg):
                dec = rp.baseline(True, age)
                fr.append({"system": s, "param": f"max_age_min={age // 60}", "UAR": (dec == AUTH)[u & o].mean(),
                           "LDSR": (dec == AUTH)[~u & o].mean(), "deferral": (dec == DEF)[o].mean(),
                           "selected": age == bc.get("max_age_s")})
        else:
            if not pc.get("feasible"):
                continue
            th = plan["calibration"]["threshold_grid"]
            r = rp.risk(pc["weights"], pc["max_age_s"])
            for su in th:
                for de in th:
                    if su > de:
                        continue
                    p = _params(dict(pc, step_up=su, defer=de))
                    dec = rp.proposed(p, r)
                    fr.append({"system": s, "param": f"step_up={su},defer={de}", "UAR": (dec == AUTH)[u & o].mean(),
                               "LDSR": (dec == AUTH)[~u & o].mean(), "deferral": (dec == DEF)[o].mean(),
                               "selected": su == pc["step_up"] and de == pc["defer"]})
    pd.DataFrame(fr).to_csv(out / "f03_frontier.csv", index=False)

    # ---------------- F04 designed staleness factorial
    try:
        des = _load(stage, "trials_designed.jsonl")
    except (FileNotFoundError, ValueError):
        des = pd.DataFrame()
    if len(des):
        f4 = des[des["family"] == "F04"].copy()
        f4["status_age_min"] = (f4["true_status_age_s"] // 60).astype(int)
        rows = _wilson_rows(f4, ["system", "status_age_min"], a, lambda g: g["truth_revoked_unknown_offline"].to_numpy(bool),
                            "revocation_exposure")
        rows += _wilson_rows(f4, ["system", "status_age_min"], a, un, "UAR")
        rows += _wilson_rows(f4, ["system", "status_age_min"], lambda g: g["truth_revoked_unknown_offline"].to_numpy(bool),
                             lambda g: np.ones(len(g), bool), "share_revoked_unknown")
        pd.DataFrame(rows).to_csv(out / "f04_staleness.csv", index=False)
        f7 = des[des["family"] == "F07"]
        rows = _wilson_rows(f7, ["system", "assurance_condition"], a, un, "UAR")
        pd.DataFrame(rows).to_csv(out / "f07_assurance.csv", index=False)

    # ---------------- F05 deferral vs maximum allowed snapshot age (test, replay)
    rows = []
    for mins in [15, 30, 60, 120, 180, 240, 360, 480, 720, 1440]:
        for s in ("B3", "PROPOSED"):
            d = tst[s]
            o = ~d["online"].to_numpy(bool)
            l = ~d["truth_unauthorized"].to_numpy(bool)
            rp = Replayer(d, cfg)
            if s == "B3":
                dec = rp.baseline(True, mins * 60)
            elif pc.get("feasible"):
                dec = rp.proposed(_params(dict(pc, max_age_s=mins * 60)))
            else:
                continue
            for nm, m in (("all_offline", o), ("legit_offline", o & l)):
                k, n = int((dec == DEF)[m].sum()), int(m.sum())
                p, lo, hi = wilson(k, n)
                rows.append({"system": s, "max_age_min": mins, "population": nm, "k": k, "n": n, "rate": p, "ci_low": lo, "ci_high": hi,
                             "UAR": (dec == AUTH)[o & ~l].mean()})
    pd.DataFrame(rows).to_csv(out / "f05_deferral_limits.csv", index=False)

    # ---------------- F06 FARE decision allocation by value band (confirm PROPOSED, offline, after mandatory+age)
    p6 = off[(off["system"] == "PROPOSED") & off["fare_level"].isin(["STANDARD_AUTH", "STEP_UP", "DEFER"])]
    f6 = p6.groupby(["value_band", "fare_level"]).size().unstack(fill_value=0)
    f6 = f6.reindex(["low", "medium", "high"]).fillna(0)
    f6.to_csv(out / "f06_fare_by_value.csv")

    # ---------------- F08 weight sensitivity on VALIDATION (thresholds re-optimised per cell on train)
    trn = ex[(ex["system"] == "PROPOSED") & (ex["split"] == "train")]
    val = ex[(ex["system"] == "PROPOSED") & (ex["split"] == "validation")]
    rows = []
    tau = plan["tau_primary"]
    for wf in np.round(np.arange(0, 1.01, 0.1), 2):
        for wv in np.round(np.arange(0, 1.01 - wf, 0.1), 2):
            rest = max(0.0, 1 - wf - wv)
            w = (float(wf), float(wv), rest / 2, rest / 2)
            c = cal.calibrate_proposed(trn, val, cfg, tau, weight_grid=[w])
            rows.append({"w_freshness": wf, "w_value": wv, "w_device": rest / 2, "w_context": rest / 2,
                         "objective_val_LDSR_at_tau": c.get("val_LDSR") if c.get("feasible") else np.nan,
                         "val_UAR": c.get("val_UAR"), "feasible": c.get("feasible")})
    pd.DataFrame(rows).to_csv(out / "f08_weights.csv", index=False)

    # ---------------- T05 attack-specific outcomes (confirm test mix + family fixtures)
    fam = _load(stage, "trials_families.jsonl")
    att = cf[cf["truth_unauthorized"]].copy()
    att["attack_or_revocation"] = np.where(att["attack"] == "none", "revoked_" + att["revocation_reason"].astype(str), att["attack"])
    t5 = att.groupby(["attack_or_revocation", "system", "decision"]).size().unstack(fill_value=0).reset_index()
    t5.to_csv(out / "t05_attack_outcomes.csv", index=False)

    # ---------------- T07 operation counts (confirm, legit authorized offline; median per system & FARE level)
    ok = off[(off["decision"] == "AUTHORIZED") & (~off["truth_unauthorized"])]
    rows = []
    for (s, lv), g in ok.groupby(["system", "fare_level"]):
        ops = pd.json_normalize(g["ops"].tolist())
        row = {"system": s, "level": lv, "n": len(g)}
        for col in ops.columns:
            row[col] = float(ops[col].median())
        rows.append(row)
    pd.DataFrame(rows).fillna(0).to_csv(out / "t07_operation_counts.csv", index=False)

    # ---------------- T10 hypothesis tests on TEST (pre-registered, see EXPERIMENT_PROTOCOL.md)
    tst_p, tst_b3 = tst["PROPOSED"], tst["B3"]
    common = sorted(set(tst_p["case_id"]) & set(tst_b3["case_id"]))
    tp_ = tst_p.set_index("case_id").loc[common].reset_index()
    tb_ = tst_b3.set_index("case_id").loc[common].reset_index()
    o = ~tp_["online"].to_numpy(bool)
    u = tp_["truth_unauthorized"].to_numpy(bool)
    legit = o & ~u
    strata = tp_["seed"].to_numpy()
    B = plan["bootstrap_resamples"]
    rpp, rpb = Replayer(tp_, cfg), Replayer(tb_, cfg)

    def eval_prop(c):
        dec = rpp.proposed(_params(c))
        return dec == AUTH, (dec == AUTH)[u & o].mean(), (dec == AUTH)[legit].mean()

    # (a) frontier statistic: max test LDSR over a method's policy sweep s.t. test UAR <= tau,
    #     re-maximised inside every bootstrap resample (accounts for selection on test).
    th = plan["calibration"]["threshold_grid"]
    sweeps = {"B3": np.array([rpb.baseline(True, a_) == AUTH for a_ in cal.b3_grid_s(cfg)]),
              "B3F": np.array([rpp.proposed(cal.b3f_params(cfg, a_, r_)) == AUTH for a_, r_ in cal.b3f_grid(cfg)])}
    if pc.get("feasible"):
        r = rpp.risk(pc["weights"], pc["max_age_s"])
        sweeps["PROPOSED"] = np.array([rpp.proposed(_params(dict(pc, step_up=a_, defer=b_)), r) == AUTH
                                       for a_ in th for b_ in th if a_ <= b_])
    um, lm = (u & o).astype(np.float32), legit.astype(np.float32)
    rng = np.random.default_rng(11)
    idx_by = [np.flatnonzero(strata == s_) for s_ in np.unique(strata)]
    W = np.zeros((B, len(u)), np.float32)
    for b_ in range(B):
        for ix in idx_by:
            np.add.at(W[b_], rng.choice(ix, len(ix)), 1.0)
    W = np.vstack([np.ones((1, len(u)), np.float32), W])  # row 0 = observed sample

    def frontier(A, tau_):
        Af = A.astype(np.float32)
        un_ = (W * um) @ Af.T / np.maximum(W @ um, 1)[:, None]
        ld_ = (W * lm) @ Af.T / np.maximum(W @ lm, 1)[:, None]
        ld_[un_ > tau_ + 1e-6] = -np.inf
        best = ld_.max(axis=1)
        best[~np.isfinite(best)] = np.nan
        return best

    t10, pvals = [], []
    taus = [tp] + [str(t) for t in plan["tau_secondary"]]
    for comp in ("B3", "B3F"):
        for tau_s in taus:
            if "PROPOSED" not in sweeps:
                continue
            fp_, fb_ = frontier(sweeps["PROPOSED"], float(tau_s)), frontier(sweeps[comp], float(tau_s))
            d_ = fp_ - fb_
            boot = d_[1:][~np.isnan(d_[1:])]
            p_ = float(min(1.0, 2 * min((boot <= 0).mean(), (boot >= 0).mean()))) if len(boot) else 1.0
            pvals.append(p_)
            t10.append({"comparison": f"Frontier LDSR(PROPOSED) - LDSR({comp}) at test UAR<={tau_s}",
                        "primary": comp == "B3" and tau_s == tp, "family": "frontier",
                        "LDSR_PROPOSED": fp_[0], "LDSR_comparator": fb_[0], "effect_pp": 100 * d_[0],
                        "ci95_low_pp": 100 * np.quantile(boot, 0.025) if len(boot) else np.nan,
                        "ci95_high_pp": 100 * np.quantile(boot, 0.975) if len(boot) else np.nan,
                        "p_value": p_, "test": "stratified case bootstrap; frontier re-maximised per resample; two-sided percentile p",
                        "n_legit_offline": int(legit.sum()), "n_unauth_offline": int((u & o).sum())})
    # (b) deployment realism: validation-selected operating points evaluated once on test
    for comp, key in (("B3", "b3"), ("B3F", "b3f")):
        for tau_s in taus:
            c_, b_ = calib["proposed"][tau_s], calib.get(key, {}).get(tau_s, {})
            if not (c_.get("feasible") and b_.get("feasible")):
                continue
            ap, uar_p, ld_p = eval_prop(c_)
            if comp == "B3":
                ab = rpb.baseline(True, b_["max_age_s"]) == AUTH
            else:
                ab = rpp.proposed(cal.b3f_params(cfg, b_["max_age_s"], b_["rule"])) == AUTH
            d_, lo_, hi_ = paired_bootstrap_diff(ap[legit], ab[legit], strata[legit], B, seed=1)
            n10, n01, p_ = mcnemar_exact(ap[legit], ab[legit])
            pvals.append(p_)
            t10.append({"comparison": f"Operating point LDSR(PROPOSED) - LDSR({comp}), validation-selected at UAR<={tau_s}",
                        "primary": False, "family": "operating point", "LDSR_PROPOSED": ld_p,
                        "LDSR_comparator": ab[legit].mean(), "test_UAR_PROPOSED": uar_p, "test_UAR_comparator": ab[u & o].mean(),
                        "effect_pp": 100 * d_, "ci95_low_pp": 100 * lo_, "ci95_high_pp": 100 * hi_, "p_value": p_,
                        "test": "paired bootstrap (CI) + exact McNemar (p); test UARs not matched",
                        "discordant_P_only": n10, "discordant_comp_only": n01,
                        "n_legit_offline": int(legit.sum()), "n_unauth_offline": int((u & o).sum())})
    for r_, pa in zip(t10, holm(pvals)):
        r_["p_holm"] = pa
    # (c) exploratory: UAR difference at the selected tau_primary configurations
    if pc.get("feasible") and bc.get("feasible"):
        ap, _, _ = eval_prop(pc)
        ab = rpb.baseline(True, bc["max_age_s"]) == AUTH
        m_ = u & o
        d_, lo_, hi_ = paired_bootstrap_diff(ap[m_], ab[m_], strata[m_], B, seed=2)
        n10, n01, p_ = mcnemar_exact(ap[m_], ab[m_])
        t10.append({"comparison": f"UAR(PROPOSED) - UAR(B3) at selected tau={tp} operating points (exploratory)",
                    "primary": False, "family": "exploratory", "effect_pp": 100 * d_, "ci95_low_pp": 100 * lo_,
                    "ci95_high_pp": 100 * hi_, "p_value": p_, "p_holm": np.nan, "test": "paired bootstrap + exact McNemar",
                    "discordant_P_only": n10, "discordant_comp_only": n01})
    pd.DataFrame(t10).to_csv(out / "t10_hypothesis_tests.csv", index=False)
    # frontier sweep for the B3F comparator (F03)
    sel_ = calib.get("b3f", {}).get(tp, {})
    b3f_rows = [{"system": "B3F", "param": f"max_age_min={a_ // 60},rule={r_}", "UAR": row[u & o].mean(), "LDSR": row[legit].mean(),
                 "deferral": np.nan, "selected": (a_, r_) == (sel_.get("max_age_s"), sel_.get("rule"))}
                for (a_, r_), row in zip(cal.b3f_grid(cfg), sweeps["B3F"])]
    pd.concat([pd.read_csv(out / "f03_frontier.csv"), pd.DataFrame(b3f_rows)]).to_csv(out / "f03_frontier.csv", index=False)

    # ablations (each variant recalibrated on train/validation at tau_primary)
    variants = {
        "full": {},
        "no_freshness": {"mask": 0}, "no_value": {"mask": 1}, "no_device": {"mask": 2}, "no_context": {"mask": 3},
        "no_step_up (defer instead)": {"step_up_enabled": False},
        "freshness_only": {"only": 0},
    }
    grid = cal.simplex(plan["calibration"]["weight_grid_step"])
    rows = []
    full_auth = None
    for name, v in variants.items():
        g = grid
        if "mask" in v:
            g = [w for w in grid if w[v["mask"]] == 0]
        if "only" in v:
            g = [tuple(1.0 if i == v["only"] else 0.0 for i in range(4))]
        c = cal.calibrate_proposed(trn, val, cfg, tau, weight_grid=g, step_up_enabled=v.get("step_up_enabled", True))
        if not c.get("feasible"):
            rows.append({"variant": name, "feasible": False})
            continue
        ap, uar, ld = eval_prop(c)
        if name == "full":
            full_auth = ap
            d = lo = hi = 0.0
        else:
            d, lo, hi = paired_bootstrap_diff(ap[legit], full_auth[legit], strata[legit], B, seed=3)
        rows.append({"variant": name, "feasible": True, "weights": c["weights"], "step_up": c["step_up"], "defer": c["defer"],
                     "test_UAR": uar, "test_LDSR": ld, "LDSR_diff_vs_full_pp": 100 * d, "ci95_low_pp": 100 * lo,
                     "ci95_high_pp": 100 * hi})
    pd.DataFrame(rows).to_csv(out / "t08_ablation.csv", index=False)

    # ---------------- scenario matrix & T06/T09 inputs
    fam[["family", "system", "case_id", "decision", "reason", "fare_level", "handover_state", "sar_decisions",
         "sar_reasons", "fulfillments", "verdict", "verdict_detail", "expected_property", "transport"]].to_csv(
        out / "scenario_matrix_long.csv", index=False)
    log(f"[{stage}] analysis written to {out}")
    return out


def environment_table() -> pd.DataFrame:
    import psutil
    import sqlite3
    pk = ["cryptography", "cbor2", "qrcode", "opencv-python", "numpy", "pandas", "scipy", "scikit-learn", "matplotlib",
          "PyYAML", "pytest", "pillow"]
    rows = [("OS", platform.platform()), ("CPU", platform.processor() or platform.machine()),
            ("Logical CPUs", str(psutil.cpu_count())), ("RAM (GB)", f"{psutil.virtual_memory().total / 2**30:.1f}"),
            ("Python", sys.version.split()[0]), ("SQLite", sqlite3.sqlite_version)]
    for p in pk:
        try:
            rows.append((p, metadata.version(p)))
        except metadata.PackageNotFoundError:
            rows.append((p, "not installed"))
    return pd.DataFrame(rows, columns=["item", "value"])
