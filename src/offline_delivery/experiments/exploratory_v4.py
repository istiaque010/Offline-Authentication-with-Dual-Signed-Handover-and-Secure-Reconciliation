"""EXPLORATORY analyses of stage v4 (NOT pre-registered; written after the confirmatory analysis, D-44).

Question raised by the confirmatory result: v0.4's LDSR gain over B3F comes from its longer signed status-age
limit (8 h vs 3.75 h). Does FARE's risk score add anything beyond a fixed rule with a longer limit?
B3F(always, limit L) is replayed exactly on PROPOSED_v04's executed probe rows (8 h policy, so every L <= 8 h is
exact; L = 3.75 h is asserted equal to the executed B3F). Outputs are labelled EXPLORATORY.
"""
from __future__ import annotations

import pandas as pd

from ..config import ROOT, load_config
from .analysis_v2 import _load, _paired
from .calibration import b3f_params
from .metrics import wilson
from .replay import AUTH, Replayer

STATUS = "EXPLORATORY (not pre-registered; replay of fresh v4 evidence after the confirmatory analysis)"
MASK = {"LDSR": ("mix", lambda v: ~v["truth_unauthorized"].astype(bool)), "UAR": ("mix", lambda v: v["truth_unauthorized"].astype(bool)),
        "exposure": ("rev", lambda v: v["truth_revoked_unknown_offline"].astype(bool)), "KC": ("kc", lambda v: v["attack"] == "compromise")}


def exploratory_v4(stage: str = "v4", cfg: dict | None = None, log=print) -> pd.DataFrame:
    cfg = cfg or load_config()
    B = cfg["experiment_plan"]["bootstrap_resamples"]
    out = ROOT / "results" / "processed" / stage
    ev = _load(stage, "trials_eval.jsonl")
    sweep = list(range(13500, 18001, 300)) + [21600, 28800]
    base = {}
    for set_ in ("mix", "rev", "kc"):
        g = ev[ev["set"] == set_]
        v = g[g["system"] == "PROPOSED_v04"].sort_values("case_id").reset_index(drop=True)
        b = g[g["system"] == "B3F"].set_index("case_id").loc[v["case_id"]].reset_index()
        base[set_] = (v, (v["decision"] == "AUTHORIZED").to_numpy(), Replayer(v, cfg),
                      (b["decision"] == "AUTHORIZED").to_numpy())
    rows = []
    for L in sweep:
        dec = {k: r.proposed(b3f_params(cfg, L, "always")) == AUTH for k, (_, _, r, _) in base.items()}
        if L == 13500:
            for k, (_, _, _, a_b) in base.items():
                if not (dec[k] == a_b).all():
                    raise RuntimeError(f"replayed B3F(3.75 h) differs from executed B3F on {k}")
        for metric, (set_, f) in MASK.items():
            v, a_v, _, _ = base[set_]
            m = (~v["online"].astype(bool) & f(v)).to_numpy()
            a = dec[set_]
            k_, n = int(a[m].sum()), int(m.sum())
            p, lo, hi = wilson(k_, n)
            d = _paired(a_v[m], a[m], v["seed"].to_numpy()[m], B, 77)
            rows.append({"B3F_limit_h": round(L / 3600, 3), "metric": metric, "B3F_rate": p, "ci_low": lo, "ci_high": hi,
                         "ucb95_one_sided": wilson(k_, n, 0.90)[2], "PROPOSED_v04_rate": a_v[m].mean(),
                         "v04_minus_B3F_pp": d["effect_pp"], "ci95_low_pp": d["ci95_low_pp"], "ci95_high_pp": d["ci95_high_pp"],
                         "p_value": d["p_value"], "n": n, "status": STATUS})
    res = pd.DataFrame(rows)
    res.to_csv(out / "exploratory_b3f_limit_sweep.csv", index=False)
    log(f"[{stage}] exploratory B3F status-age sweep ({len(sweep)} limits) -> exploratory_b3f_limit_sweep.csv")
    return res
