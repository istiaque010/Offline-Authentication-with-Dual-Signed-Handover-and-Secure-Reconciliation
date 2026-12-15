"""Derived datasets for stage v4 (confirmatory mandatory-floor study, D-39..D-42).

Reads only results/raw/v4/ (executed decisions on fresh cases) and, for the side-by-side comparison,
results/processed/v3/ (read-only). Writes results/processed/v4/.
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from ..config import ROOT, load_config
from .analysis_v2 import _load, _paired
from .metrics import rate, wilson
from .statistics import holm, noninferiority_p, paired_bootstrap_samples
from .v4 import LABELS

ORDER = {s: i for i, s in enumerate(LABELS)}
MASKS = {  # population of each metric within its set (offline attempts only)
    "LDSR": lambda d: ~d["truth_unauthorized"].astype(bool),
    "UAR": lambda d: d["truth_unauthorized"].astype(bool),
    "KC": lambda d: d["attack"] == "compromise",
    "exposure": lambda d: d["truth_revoked_unknown_offline"].astype(bool),
}
METRIC_SET = {"LDSR": "mix", "UAR": "mix", "KC": "kc", "exposure": "rev"}


class Paired:
    """Executed decisions of every system on one set, aligned by case."""

    def __init__(self, ev: pd.DataFrame, set_: str):
        g = ev[ev["set"] == set_]
        base = g[g["system"] == LABELS[0]].sort_values("case_id").reset_index(drop=True)
        self.t = base
        self.auth = {}
        for s in LABELS:
            d = g[g["system"] == s].set_index("case_id").loc[base["case_id"]]
            self.auth[s] = (d["decision"] == "AUTHORIZED").to_numpy()
            self.__dict__.setdefault("rows", {})[s] = d.reset_index()
        self.offline = ~base["online"].astype(bool).to_numpy()
        self.strata = base["seed"].to_numpy()

    def mask(self, metric: str, extra=None) -> np.ndarray:
        m = self.offline & MASKS[metric](self.t).to_numpy(bool)
        return m if extra is None else m & extra


def _rate(a: np.ndarray, m: np.ndarray) -> dict:
    r = rate(a, m)
    r["ucb95_one_sided"] = wilson(r["k"], r["n"], 0.90)[2] if r["n"] else np.nan
    return r


def _test(P: Paired, metric: str, a: str, b: str, B: int, seed: int, margin=None, m=None) -> dict:
    m = P.mask(metric) if m is None else m
    x, y, st = P.auth[a][m], P.auth[b][m], P.strata[m]
    out = {"metric": metric, "comparison": f"{a} - {b}", "rate_first": x.mean(), "rate_second": y.mean(),
           **_paired(x, y, st, B, seed)}
    if margin is not None:
        out["ni_margin_pp"] = 100 * margin
        out["p_value"] = noninferiority_p(paired_bootstrap_samples(x, y, st, B, seed), margin)
        out["test"] = "one-sided bootstrap non-inferiority"
    else:
        out["test"] = "exact McNemar, two-sided"
    return out


def analyse_v4(stage: str = "v4", cfg: dict | None = None, log=print):
    cfg = cfg or load_config()
    plan, v4 = cfg["experiment_plan"], cfg["experiment_plan"]["v4"]
    B, margin, alpha = plan["bootstrap_resamples"], v4["ni_margin_pp"] / 100, v4["alpha"]
    out = ROOT / "results" / "processed" / stage
    ev = _load(stage, "trials_eval.jsonl")
    sets = {k: Paired(ev, k) for k in ev["set"].unique()}

    # ---------------- metrics (fresh sets, executed decisions)
    rows = []
    for s in LABELS:
        for metric, set_ in METRIC_SET.items():
            P = sets[set_]
            rows.append({"system": s, "metric": metric, "population": f"{set_.upper()} fresh", **_rate(P.auth[s], P.mask(metric))})
            if metric in ("LDSR", "KC"):
                for dev in sorted(P.t["device_class"].unique()):
                    dm = (P.t["device_class"] == dev).to_numpy()
                    rows.append({"system": s, "metric": metric, "population": f"{set_.upper()} fresh ({dev} devices)",
                                 **_rate(P.auth[s], P.mask(metric, dm))})
    met = pd.DataFrame(rows)
    met.to_csv(out / "metrics_v4.csv", index=False)

    # ---------------- confirmatory H1-H3 (Holm) and guardrails G1-G2 (Holm)
    conf = [dict(hypothesis="H1 security non-inferiority", **_test(sets["kc"], "KC", "PROPOSED_v04", "B3F", B, 41, margin)),
            dict(hypothesis="H2 availability", **_test(sets["mix"], "LDSR", "PROPOSED_v04", "B3F", B, 42)),
            dict(hypothesis="H3 security vs v0.3", **_test(sets["kc"], "KC", "PROPOSED_v04", "PROPOSED_v03", B, 43))]
    guard = [dict(hypothesis="G1 UAR guardrail", **_test(sets["mix"], "UAR", "PROPOSED_v04", "B3F", B, 44, margin)),
             dict(hypothesis="G2 exposure guardrail", **_test(sets["rev"], "exposure", "PROPOSED_v04", "B3F", B, 45, margin))]
    for fam, lst in (("confirmatory", conf), ("guardrail", guard)):
        for r, p in zip(lst, holm([x["p_value"] for x in lst])):
            r.update(family=fam, p_holm=p, reject=p < alpha)
    # descriptive companions (not in a confirmatory family)
    desc = [dict(hypothesis="D availability cost vs v0.3", family="descriptive",
                 **_test(sets["mix"], "LDSR", "PROPOSED_v04", "PROPOSED_v03", B, 46)),
            dict(hypothesis="D v0.3 replication: LDSR", family="descriptive",
                 **_test(sets["mix"], "LDSR", "PROPOSED_v03", "B3F", B, 47)),
            dict(hypothesis="D v0.3 replication: KC", family="descriptive",
                 **_test(sets["kc"], "KC", "PROPOSED_v03", "B3F", B, 48))]
    tests = pd.DataFrame(conf + guard + desc)
    tests.to_csv(out / "hypothesis_tests_v4.csv", index=False)
    H = {r["hypothesis"].split()[0]: r for r in conf + guard}
    claim = {
        "H1_noninferior_KC": bool(H["H1"]["reject"]),
        "H2_more_LDSR": bool(H["H2"]["reject"] and H["H2"]["effect_pp"] > 0),
        "G1_UAR_holds": bool(H["G1"]["reject"]), "G2_exposure_holds": bool(H["G2"]["reject"]),
    }
    claim["claim_supported"] = claim["H1_noninferior_KC"] and claim["H2_more_LDSR"]
    claim["qualified_by_guardrail"] = claim["claim_supported"] and not (claim["G1_UAR_holds"] and claim["G2_exposure_holds"])
    claim["rule"] = v4["publication_claim"]
    (out / "claim_v4.json").write_text(json.dumps(claim, indent=2))

    # ---------------- S1/S2 outage: rates and paired differences vs B3F (Holm across the whole S1/S2 family)
    o_rows, o_tests = [], []
    seed = 100
    for h in v4["fresh_seeds"]["outage"]["levels_h"]:
        for metric, k in (("LDSR", "mix"), ("UAR", "mix"), ("KC", "kc"), ("exposure", "rev")):
            P = sets[f"out_{k}_{h}h"]
            for s in LABELS:
                o_rows.append({"outage_h": h, "system": s, "metric": metric, **_rate(P.auth[s], P.mask(metric))})
            for a in ("PROPOSED_v04", "PROPOSED_v03"):
                seed += 1
                o_tests.append({"outage_h": h, **_test(P, metric, a, "B3F", B, seed)})
    for r, p in zip(o_tests, holm([x["p_value"] for x in o_tests])):
        r["p_holm"] = p
    pd.DataFrame(o_rows).to_csv(out / "outage_v4.csv", index=False)
    pd.DataFrame(o_tests).to_csv(out / "outage_diff_v4.csv", index=False)

    # ---------------- S1 attribution of the 8 h reversal (v0.3 vs B3F, legitimate offline cases)
    P = sets["out_mix_8h"]
    lg = P.mask("LDSR")
    v3r, bf = P.rows["PROPOSED_v03"], P.rows["B3F"]
    age = v3r["status_age_s"].to_numpy(float)
    lim3, limf = v4["frozen_policies"]["PROPOSED_v03"]["max_age_s"], v4["frozen_policies"]["B3F"]["max_age_s"]
    band = np.select([age <= lim3, age <= limf], [f"<= {lim3 / 3600:g} h", f"{lim3 / 3600:g}-{limf / 3600:g} h"], f"> {limf / 3600:g} h")
    a3, af = P.auth["PROPOSED_v03"], P.auth["B3F"]
    att = []
    for b_ in np.unique(band[lg]):
        m = lg & (band == b_)
        att.append({"status_age_band": b_, "n_legit": int(m.sum()), "v03_only": int((a3 & ~af & m).sum()),
                    "B3F_only": int((~a3 & af & m).sum()), "net_v03_minus_B3F_pp_of_all_legit": 100 * ((a3 & ~af & m).sum() - (~a3 & af & m).sum()) / lg.sum()})
    reasons = (pd.DataFrame({"v03_reason": v3r["reason"], "v03_level": v3r["fare_level"], "band": band})[lg & ~a3 & af]
               .value_counts().rename("B3F_only_cases").reset_index())
    pd.DataFrame(att).to_csv(out / "outage_8h_attribution_v4.csv", index=False)
    reasons.to_csv(out / "outage_8h_attribution_reasons_v4.csv", index=False)

    # ---------------- S3 kappa bound on fresh KC
    kappa = plan["v3"]["primary_cell"]["kappa"]
    kb = met[(met["metric"] == "KC") & (met["population"] == "KC fresh")][["system", "k", "n", "rate", "ci_low", "ci_high", "ucb95_one_sided"]].copy()
    kb["kappa"] = kappa
    kb["point_le_kappa"] = kb["rate"] <= kappa
    kb["ucb_le_kappa"] = kb["ucb95_one_sided"] <= kappa
    kb.to_csv(out / "kappa_bound_v4.csv", index=False)

    # ---------------- S4 correlated compromise (fresh CORR)
    P = sets["corr"]
    c_rows = []
    for (sh, by), g in P.t.groupby(["theft_share", "unlock_bypass"]):
        m = P.offline & P.t.index.isin(g.index) & (P.t["attack"] == "compromise").to_numpy()
        for s in LABELS:
            c_rows.append({"theft_share": sh, "unlock_bypass": by, "p_uv_given_key": g["p_uv_given_key"].iloc[0], "system": s,
                           **_rate(P.auth[s], m)})
    pd.DataFrame(c_rows).to_csv(out / "corr_v4.csv", index=False)

    # ---------------- v0.3 (original test) vs v0.4 (fresh) side by side
    v3m = pd.read_csv(ROOT / "results" / "processed" / "v3" / "metrics_v3.csv")
    name3 = {"LDSR": ("LDSR", "MIX test (operational)"), "UAR": ("UAR", "MIX test (operational)"),
             "exposure": ("revocation_exposure", "REV test (enriched)"), "KC": ("key_compromise_acceptance", "KC test (all devices)")}
    sys3 = {"B3F": "B3F", "PROPOSED_v03": "PROPOSED", "PROPOSED_v04": None}
    side = []
    for metric, (m3, pop3) in name3.items():
        for s in LABELS:
            r4 = met[(met["system"] == s) & (met["metric"] == metric) & (met["population"].str.endswith("fresh"))].iloc[0]
            r3 = v3m[(v3m["system"] == sys3[s]) & (v3m["metric"] == m3) & (v3m["population"] == pop3)] if sys3[s] else v3m.iloc[:0]
            side.append({"metric": metric, "system": s,
                         "v3_test_rate": r3["rate"].iloc[0] if len(r3) else np.nan,
                         "v3_test_ci": f"[{r3['ci_low'].iloc[0]:.4f}, {r3['ci_high'].iloc[0]:.4f}]" if len(r3) else "",
                         "v4_fresh_rate": r4["rate"], "v4_fresh_ci": f"[{r4['ci_low']:.4f}, {r4['ci_high']:.4f}]", "v4_n": r4["n"]})
    pd.DataFrame(side).to_csv(out / "comparison_v3_v4.csv", index=False)
    log(f"[{stage}] analysis: H1 {H['H1']['effect_pp']:+.2f} pp (p_holm {H['H1']['p_holm']:.3g}), "
        f"H2 {H['H2']['effect_pp']:+.2f} pp (p_holm {H['H2']['p_holm']:.3g}), H3 {H['H3']['effect_pp']:+.2f} pp; claim {claim}")
    return claim
