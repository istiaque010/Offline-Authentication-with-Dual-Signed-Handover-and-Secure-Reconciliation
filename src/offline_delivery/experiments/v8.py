"""Study 4 (docs/plans/STUDY4_UNCERTAINTY_ADJUDICATION_AND_FIXED_RULE.md).

Stage ``v8a``: uncertainty-aware adjudication (design A5) against SAR and upload-time checking, judged by the
unchanged stage v7b oracle on fresh histories. A5 is one source substitution applied through the existing
``v7b._server_class`` mechanism, so ``actors/server.py`` is not edited.

Stage ``v8b``: the frozen risk-scored policy against a fixed status-age rule whose limit is chosen on stage v3
VALIDATION data only (``calibrate_v8b``), then both executed on fresh cases.
"""
from __future__ import annotations

import glob
import json
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

from ..config import ROOT, deep_merge
from ..data.scenario_generator import generate_mix
from . import calibration_v3 as cv3
from . import v6
from .analysis_v2 import _load, _paired
from .analysis_v7 import METRICS, SEMANTICS, compare, cp, label, score, upper
from .calibration import assert_no_test, b3f_params
from .metrics import rate, wilson
from .replay import AUTH, Replayer, validate_replay
from .runner import join_truth
from .statistics import holm, noninferiority_p, paired_bootstrap_samples
from .v3 import execute
from .v4 import KEEP, frozen_specs
from .v7b import _prepare, replay

H = 3600
A5_OLD = "            return eid, SarDecision.ACCEPTED, Reason.REVOKED_AFTER_HANDOVER, pkg, order"


def a5_mutant(window_s: int) -> tuple[str, str]:
    """A revocation effective after the signed handover time but within ``window_s`` of it goes to review."""
    new = (f'            if self.sar_mode == "uncertainty" and eff - t_i <= {int(window_s)}:  # Study 4, design A5\n'
           "                return eid, SarDecision.DISPUTED, Reason.REVOKED_DURING_OUTAGE, pkg, order\n" + A5_OLD)
    return A5_OLD, new


# ------------------------------------------------------------------ seeds
def study4_seeds(study: dict) -> set[int]:
    a, b = study["v8a"], study["v8b"]
    mine = set()
    for mode in ("evaluation", "development"):
        mine |= set(range(a["seed_base"][mode], a["seed_base"][mode] + len(a["strata"])))
        for s in b["sets"][mode].values():
            mine |= set(s["seeds"])
    return mine


def check_fresh(cfg: dict, study: dict, study3: dict) -> dict:
    """Study 4 seeds must not appear in any manifest, stage, earlier study or reserved range."""
    prior = set()
    for f in glob.glob(str(ROOT / "data" / "manifests" / "*.jsonl")):
        if Path(f).name.startswith("v8"):
            continue
        with open(f, encoding="utf-8") as fh:
            prior |= {json.loads(line).get("seed") for line in fh}
    for st in cfg["experiment_plan"]["stages"].values():
        prior |= set(st["seeds"]) | {s + 500 for s in st["seeds"]}
    prior |= set(v6.v6_seeds(cfg))
    prior |= set(range(10001, 13522)) | set(range(15001, 15702))
    for mode in ("evaluation", "development"):   # Study 3 (stage v7)
        a, b = study3["v7a"], study3["v7b"]
        prior |= set(range(a["seed_base"][mode], a["seed_base"][mode] + 60))
        prior |= set(range(b["seed_base"][mode], b["seed_base"][mode] + 50))
        prior |= set(range(b["crash"]["seed_base"][mode], b["crash"]["seed_base"][mode] + 30))
    prior.discard(None)
    mine = study4_seeds(study)
    clash = sorted(mine & prior)
    if clash:
        raise SystemExit(f"Study 4 seeds are not fresh: {clash[:10]}")
    return {"prior_seeds_checked": len(prior), "study4_seeds": len(mine), "overlap": clash}


# ------------------------------------------------------------------ v8a: run
def run_v8a(cfg: dict, study: dict, mode: str, log=print, workers: int = 12) -> None:
    plan = study["v8a"]
    n, base = plan["histories"][mode], plan["seed_base"][mode]
    stage = "v8a" if mode == "evaluation" else "v8a_dev"
    raw = ROOT / "results" / "raw" / stage
    raw.mkdir(parents=True, exist_ok=True)
    rt = ROOT / cfg["default"]["runtime_dir"] / stage
    t0 = time.time()
    seeds = {st: base + i for i, st in enumerate(plan["strata"])}
    with ProcessPoolExecutor(max_workers=workers) as ex:
        list(ex.map(_prepare, [(cfg, st, seeds[st], n, plan, str(rt / st)) for st in plan["strata"]]))
    log(f"[{stage}] prepared in {time.time() - t0:.0f}s")
    hs = []
    for st in plan["strata"]:
        hs += json.loads((rt / st / "histories.json").read_text())
    (raw / "histories.json").write_text(json.dumps(hs))
    mutant = a5_mutant(plan["uncertainty_window_s"])
    jobs = []
    for st in plan["strata"]:
        orders = range(plan["order_replays"]) if st in plan["order_strata"] else [0]
        for design, spec in plan["designs"].items():
            for o in orders:
                jobs.append((st, design, spec, o, seeds[st], str(rt / st), plan["settlement_window_h"] * H,
                             mutant if spec["mutant"] else None))
    with ProcessPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(replay, jobs))
    with open(raw / "decisions.jsonl", "w", encoding="utf-8") as fh:
        for rows in res:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
    (raw / "seeds.json").write_text(json.dumps({"strata": seeds, "uncertainty_window_s": plan["uncertainty_window_s"]}, indent=2))
    log(f"[{stage}] complete in {time.time() - t0:.0f}s")
    if mode == "evaluation":
        import shutil
        shutil.rmtree(rt, ignore_errors=True)


# ------------------------------------------------------------------ v8a: analysis
FAMILY_A = [("U1", "incorrect_acceptance", "A5", "SAR"), ("U2", "false_dispute", "A5", "SAR"),
            ("U3", "false_dispute", "A5", "A2")]


def analyse_v8a(study: dict, stage: str = "v8a") -> dict:
    raw, proc = ROOT / "results" / "raw" / stage, ROOT / "results" / "processed" / stage
    proc.mkdir(parents=True, exist_ok=True)
    B = study["statistics"]["bootstrap_resamples"]
    hs = {h["history_id"]: h for h in json.loads((raw / "histories.json").read_text())}
    rows = [json.loads(line) for line in open(raw / "decisions.jsonl", encoding="utf-8")]
    sc = score(hs, rows)
    dec = sc[sc.decidable]
    tot = []
    for (sem, des), g in dec.groupby(["semantics", "design"]):
        for m in METRICS:
            k, n = int(g[m].sum()), len(g)
            lo, hi = cp(k, n)
            tot.append({"semantics": sem, "design": des, "metric": m, "errors": k, "n": n, "rate": k / n,
                        "ci_lo": lo, "ci_hi": hi, "upper_95": upper(k, n)})
    pd.DataFrame(tot).to_csv(proc / "metrics_total.csv", index=False)
    strat = dec.groupby(["semantics", "stratum", "design"])[METRICS].agg("sum").reset_index()
    strat = strat.merge(dec.groupby(["semantics", "stratum", "design"]).size().rename("n").reset_index())
    strat.to_csv(proc / "metrics_by_stratum.csv", index=False)
    out = []
    for sem in SEMANTICS:
        g = dec[dec.semantics == sem]
        for hid, metric, a, b in FAMILY_A + [("D", m, "A5", "SAR") for m in ("incorrect_rejection", "missed_fulfillment",
                                                                              "attribution_error", "double_fulfillment")]:
            x, y = g[g.design == a].set_index("history_id"), g[g.design == b].set_index("history_id")
            ids = x.index.intersection(y.index)
            xs, ys = x.loc[ids, metric].to_numpy(bool), y.loc[ids, metric].to_numpy(bool)
            c = compare(xs, ys, x.loc[ids, "stratum"].astype("category").cat.codes.to_numpy(), B)
            c.update(semantics=sem, hypothesis=hid, metric=metric, comparison=f"{a}-{b}",
                     upper_a=upper(int(xs.sum()), len(xs)), upper_b=upper(int(ys.sum()), len(ys)))
            out.append(c)
    comp = pd.DataFrame(out)
    comp["p_holm"] = np.nan
    for sem in SEMANTICS:
        m = (comp.semantics == sem) & comp.hypothesis.isin(["U1", "U2", "U3"])
        comp.loc[m, "p_holm"] = holm(comp.loc[m, "p"].tolist())
    comp["label"] = [label(r.p_holm if r.p_holm == r.p_holm else r.p, r["diff"], r.upper_a, r.upper_b, r.ci_lo, r.ci_hi)
                     for _, r in comp.iterrows()]
    comp.to_csv(proc / "comparisons.csv", index=False)
    s1 = comp[comp.semantics == "S1"].set_index("hypothesis")
    pd_ = study["statistics"]["practical_difference_pp"] / 100
    verdict = {
        "U1_supported": bool(s1.loc["U1", "p_holm"] < 0.05 and s1.loc["U1", "diff"] <= -pd_),
        "U3_supported": bool(s1.loc["U3", "p_holm"] < 0.05 and s1.loc["U3", "diff"] <= -pd_),
        "U2_cost_pp": float(100 * s1.loc["U2", "diff"]),
    }
    verdict["A5_claimed_as_improvement"] = verdict["U1_supported"] and verdict["U3_supported"]
    frame = pd.DataFrame([{k: r[k] for k in ("history_id", "stratum", "design", "order", "fulfilled")} for r in rows
                          if r["stratum"] in study["v8a"]["order_strata"]])
    amb = frame.fillna("none").groupby(["stratum", "design", "history_id"]).fulfilled.nunique().gt(1) \
        .groupby(["stratum", "design"]).agg(["sum", "size"]).reset_index()
    amb.columns = ["stratum", "design", "order_sensitive", "n"]
    amb.to_csv(proc / "order_sensitivity.csv", index=False)
    (proc / "verdict.json").write_text(json.dumps(verdict, indent=2))
    return verdict


# ------------------------------------------------------------------ v8b: calibration on validation data only
def calibrate_v8b(cfg: dict, study: dict, log=print) -> dict:
    """Largest fixed limit whose VALIDATION revocation exposure does not exceed PROPOSED_v04's."""
    ex = _load("v3", "trials_explore.jsonl")
    val = ex[(ex["split"] == "validation") & (ex["system"] == "PROPOSED")]
    assert_no_test(val)
    assert (val["policy_max_status_age_s"] == 28800).all(), "probe must cover every limit up to 8 h"
    fp = cfg["experiment_plan"]["v4"]["frozen_policies"]
    v04 = cv3.params_of(fp["PROPOSED_v04"])
    g = study["v8b"]["calibration_limits_s"]
    limits = list(range(g["start"], g["stop"] + 1, g["step"]))
    sets = {}
    for name, mask in (("rev", lambda d: d["truth_revoked_unknown_offline"].astype(bool)),
                       ("mix", lambda d: ~d["truth_unauthorized"].astype(bool)),
                       ("kc", lambda d: d["attack"] == "compromise")):
        d = val[val["set"] == name].sort_values("case_id").reset_index(drop=True)
        sets[name] = (Replayer(d, cfg), (~d["online"].astype(bool) & mask(d)).to_numpy())
    metric = {"rev": "exposure", "mix": "LDSR", "kc": "KC"}

    def rates(params):
        return {metric[k]: float((r.proposed(params) == AUTH)[m].mean()) for k, (r, m) in sets.items()}

    base = rates(v04)
    grid = [{"limit_s": L, **rates(b3f_params(cfg, L, "always"))} for L in limits]
    ok = [x for x in grid if x["exposure"] <= base["exposure"] + 1e-12]
    if not ok:
        raise SystemExit("no fixed limit meets PROPOSED_v04's validation exposure")
    chosen = max(ok, key=lambda x: x["limit_s"])
    out = {"rule": "largest limit with validation exposure <= PROPOSED_v04 validation exposure (point estimates)",
           "data": "results/raw/v3/trials_explore.jsonl, split=validation, system=PROPOSED (8 h probe)",
           "n_validation": {k: int(m.sum()) for k, (_, m) in sets.items()},
           "PROPOSED_v04_validation": base, "grid": grid, "L_star_s": chosen["limit_s"],
           "L_star_h": round(chosen["limit_s"] / H, 3), "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    d = ROOT / "results" / "processed" / "v8b_calibration"
    d.mkdir(parents=True, exist_ok=True)
    (d / "calibration.json").write_text(json.dumps(out, indent=2))
    log(f"[v8b] calibrated on validation: L* = {out['L_star_h']} h; PROPOSED_v04 validation exposure "
        f"{100 * base['exposure']:.2f} %, B3F(L*) {100 * chosen['exposure']:.2f} %")
    return out


def specs_v8b(cfg: dict) -> dict:
    cal = json.loads((ROOT / "results" / "processed" / "v8b_calibration" / "calibration.json").read_text())
    S = frozen_specs(cfg)
    b = b3f_params(cfg, cal["L_star_s"], "always")
    cal_spec = {"system": "B3F", "label": "B3F_cal", "policy_age": b.max_age_s, "params": b,
                "prop": {"weights": list(b.weights), "step_up": b.step_up, "defer": b.defer}}
    return {"PROPOSED_v04": S["PROPOSED_v04"], "B3F_cal": cal_spec, "B3F": S["B3F"]}


LABELS_B = ["PROPOSED_v04", "B3F_cal", "B3F"]


def run_v8b(cfg: dict, study: dict, mode: str, log=print) -> None:
    stage = "v8b" if mode == "evaluation" else "v8b_dev"
    raw = ROOT / "results" / "raw" / stage
    raw.mkdir(parents=True, exist_ok=True)
    rt = ROOT / cfg["default"]["runtime_dir"] / stage
    plan = cfg["experiment_plan"]
    fs = study["v8b"]["sets"][mode]
    kc_cfg = deep_merge(cfg, {"scenarios": plan["v3"]["key_compromise_set"]["overrides"]})
    rev_cfg = deep_merge(cfg, {"scenarios": {"revocation": {"hazard_per_hour": fs["rev"]["revocation_hazard_per_hour"]}}})
    per = lambda s: s["cases"] // len(s["seeds"])
    sets = {"mix": [c for s in fs["mix"]["seeds"] for c in generate_mix(cfg, s, per(fs["mix"]))],
            "rev": [dict(c, family="REV") for s in fs["rev"]["seeds"] for c in generate_mix(rev_cfg, s, per(fs["rev"]))],
            "kc": [dict(c, family="KC") for s in fs["kc"]["seeds"] for c in generate_mix(kc_cfg, s, per(fs["kc"]))]}
    S = specs_v8b(cfg)
    trials, cons = [], {}
    t0 = time.time()
    for name, cases in sets.items():
        for lab, spec in S.items():
            rows, _ = execute(cfg, spec, cases, rt, "bypass", f"{stage}_{name}", probe=True, keep=KEEP)
            d = join_truth(rows, cases).assign(set=name)
            d["system"] = lab
            cons[f"{lab}/{name}"] = validate_replay(d, Replayer(d, cfg).proposed(spec["params"]))
            trials.append(d)
        log(f"[{stage}] {name}: {len(cases)} cases x {len(S)} systems; replay mismatches "
            f"{sum(v['mismatches'] for k, v in cons.items() if k.endswith('/' + name))}")
    pd.concat(trials, ignore_index=True).to_json(raw / "trials_eval.jsonl", orient="records", lines=True)
    (raw / "replay_validation.json").write_text(json.dumps(cons, indent=2))
    log(f"[{stage}] complete in {time.time() - t0:.0f}s")
    if mode == "evaluation":
        import shutil
        shutil.rmtree(rt, ignore_errors=True)


# ------------------------------------------------------------------ v8b: analysis
MASKS = {"LDSR": lambda d: ~d["truth_unauthorized"].astype(bool), "UAR": lambda d: d["truth_unauthorized"].astype(bool),
         "KC": lambda d: d["attack"] == "compromise", "exposure": lambda d: d["truth_revoked_unknown_offline"].astype(bool)}
METRIC_SET = {"LDSR": "mix", "UAR": "mix", "KC": "kc", "exposure": "rev"}


def analyse_v8b(study: dict, stage: str = "v8b") -> dict:
    proc = ROOT / "results" / "processed" / stage
    proc.mkdir(parents=True, exist_ok=True)
    B, margin = study["statistics"]["bootstrap_resamples"], study["statistics"]["ni_margin_pp"] / 100
    ev = _load(stage, "trials_eval.jsonl")
    P = {}
    for set_ in ev["set"].unique():
        g = ev[ev["set"] == set_]
        base = g[g["system"] == LABELS_B[0]].sort_values("case_id").reset_index(drop=True)
        auth = {s: (g[g["system"] == s].set_index("case_id").loc[base["case_id"]]["decision"] == "AUTHORIZED").to_numpy()
                for s in LABELS_B}
        P[set_] = (base, auth, ~base["online"].astype(bool).to_numpy(), base["seed"].to_numpy())
    rows = []
    for s in LABELS_B:
        for metric, set_ in METRIC_SET.items():
            base, auth, off, _ = P[set_]
            r = rate(auth[s], off & MASKS[metric](base).to_numpy(bool))
            rows.append({"system": s, "metric": metric, **r})
    pd.DataFrame(rows).to_csv(proc / "metrics_v8b.csv", index=False)

    def test(metric, a, b, seed, ni=False):
        base, auth, off, st = P[METRIC_SET[metric]]
        m = off & MASKS[metric](base).to_numpy(bool)
        x, y = auth[a][m], auth[b][m]
        out = {"metric": metric, "comparison": f"{a} - {b}", "rate_first": float(x.mean()), "rate_second": float(y.mean()),
               **_paired(x, y, st[m], B, seed)}
        if ni:
            out.update(ni_margin_pp=100 * margin, test="one-sided bootstrap non-inferiority",
                       p_value=noninferiority_p(paired_bootstrap_samples(x, y, st[m], B, seed), margin))
        else:
            out["test"] = "exact McNemar, two-sided"
        return out

    fam = [dict(hypothesis="R1 availability", **test("LDSR", "PROPOSED_v04", "B3F_cal", 81)),
           dict(hypothesis="R2 KC non-inferiority", **test("KC", "PROPOSED_v04", "B3F_cal", 82, ni=True)),
           dict(hypothesis="R3 UAR non-inferiority", **test("UAR", "PROPOSED_v04", "B3F_cal", 83, ni=True))]
    for r, p in zip(fam, holm([x["p_value"] for x in fam])):
        r.update(family="confirmatory", p_holm=p, reject=p < 0.05)
    desc = [dict(hypothesis="calibration check", family="descriptive", **test("exposure", "PROPOSED_v04", "B3F_cal", 84)),
            dict(hypothesis="reference", family="descriptive", **test("LDSR", "B3F_cal", "B3F", 85)),
            dict(hypothesis="reference", family="descriptive", **test("exposure", "B3F_cal", "B3F", 86))]
    pd.DataFrame(fam + desc).to_csv(proc / "hypothesis_tests_v8b.csv", index=False)
    r1, r2, r3, chk = fam[0], fam[1], fam[2], desc[0]
    verdict = {"R1_reject_equal": bool(r1["reject"]), "R1_effect_pp": float(r1["effect_pp"]),
               "R2_KC_noninferior": bool(r2["reject"]), "R3_UAR_noninferior": bool(r3["reject"]),
               "exposure_diff_pp": float(chk["effect_pp"]), "calibration_transferred": bool(abs(chk["effect_pp"]) <= 1.0)}
    verdict["score_adds_availability"] = verdict["R1_reject_equal"] and r1["effect_pp"] > 0 and verdict["R2_KC_noninferior"] \
        and verdict["R3_UAR_noninferior"]
    verdict["fixed_rule_authorizes_more"] = verdict["R1_reject_equal"] and r1["effect_pp"] < 0
    (proc / "verdict.json").write_text(json.dumps(verdict, indent=2))
    return verdict
