"""v0.4 figures (Y01-Y03) and tables (YT01-YT05) from measured stage-v4 artifacts only.
Same conventions as the W/WT artifacts: 300 dpi PNG + vector PDF + the exact plotted CSV;
tables as CSV + Markdown + LaTeX."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import pandas as pd

from ..config import ROOT, load_config
from .generate_tables import _md, _tex
from .style import COLORS, MARKERS, plt, save, setup
from .v2_report import pct

SYS = ["B3F", "PROPOSED_v03", "PROPOSED_v04"]
NAME = {"B3F": "B3F Fixed freshness + always step-up", "PROPOSED_v03": "Proposed v0.3 (conditional floor)",
        "PROPOSED_v04": "Proposed v0.4 (mandatory floor)"}
COL = {"B3F": COLORS["B3F"], "PROPOSED_v03": "#9467bd", "PROPOSED_v04": COLORS["PROPOSED"]}
MRK = {"B3F": MARKERS["B3F"], "PROPOSED_v03": "*", "PROPOSED_v04": MARKERS["PROPOSED"]}
METRIC = {"LDSR": "Legitimate deliveries authorized (LDSR)", "KC": "Stolen-key attempts accepted",
          "UAR": "Unauthorized acceptance (UAR)", "exposure": "Revoked deliveries authorized"}


def make_figures_v4(stage: str = "v4", cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    setup(cfg)
    P = ROOT / "results" / "processed" / stage
    out = ROOT / "results" / "figures" / stage
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    made = []

    def emit(fid, fig, data: pd.DataFrame, sources):
        base = out / fid
        paths = save(fig, base)
        data.to_csv(f"{base}_data.csv", index=False)
        made.append({"artifact_id": fid, "outputs": paths + [f"{base}_data.csv"], "sources": [str(Path(s).relative_to(ROOT)) for s in sources]})
        log(f"  {fid} -> {Path(paths[0]).name}")

    # Y01 security vs availability on fresh cases, per device class ----------------------------------
    p = P / "metrics_v4.csv"
    m = pd.read_csv(p)
    pops = [("all", "fresh"), ("uv", "fresh (uv devices)"), ("software", "fresh (software devices)")]
    rows = []
    for s in SYS:
        for dev, suffix in pops:
            k = m[(m["system"] == s) & (m["metric"] == "KC") & (m["population"] == f"KC {suffix}")].iloc[0]
            l_ = m[(m["system"] == s) & (m["metric"] == "LDSR") & (m["population"] == f"MIX {suffix}")].iloc[0]
            rows.append({"system": s, "device": dev, "KC": k["rate"], "KC_ci_low": k["ci_low"], "KC_ci_high": k["ci_high"],
                         "LDSR": l_["rate"], "LDSR_ci_low": l_["ci_low"], "LDSR_ci_high": l_["ci_high"]})
    d = pd.DataFrame(rows)
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.8), sharey=False)
    for ax, (dev, _) in zip(axes, pops):
        for s in SYS:
            g = d[(d["system"] == s) & (d["device"] == dev)]
            ax.errorbar(100 * g["KC"], 100 * g["LDSR"], xerr=[100 * (g["KC"] - g["KC_ci_low"]), 100 * (g["KC_ci_high"] - g["KC"])],
                        yerr=[100 * (g["LDSR"] - g["LDSR_ci_low"]), 100 * (g["LDSR_ci_high"] - g["LDSR"])], color=COL[s], marker=MRK[s],
                        ms=7, capsize=2, lw=1, ls="none", label=NAME[s])
        ax.set_title({"all": "All recipients", "uv": "Recipients with a second factor", "software": "Recipients without a second factor"}[dev])
        ax.set_xlabel("Stolen-key attempts accepted (%)")
        ax.grid(alpha=0.3)
    axes[0].set_ylabel("Legitimate offline deliveries authorized (%)")
    axes[0].legend(fontsize=7, loc="lower right")
    fig.suptitle("Fresh held-out cases (v0.4): better = up and left; Wilson 95 % CI", fontsize=9)
    fig.tight_layout()
    emit("Y01", fig, d, [p])

    # Y02 outage duration: LDSR, KC, exposure ---------------------------------------------------------
    p = P / "outage_v4.csv"
    o = pd.read_csv(p)
    o = o[o["metric"].isin(["LDSR", "KC", "exposure"])]
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.8))
    for ax, met in zip(axes, ("LDSR", "KC", "exposure")):
        for s in SYS:
            g = o[(o["system"] == s) & (o["metric"] == met)].sort_values("outage_h")
            ax.errorbar(g["outage_h"], 100 * g["rate"], yerr=[100 * (g["rate"] - g["ci_low"]), 100 * (g["ci_high"] - g["rate"])],
                        color=COL[s], marker=MRK[s], ms=5, capsize=2, lw=1, label=NAME[s])
        ax.set_xscale("log")
        ax.set_xticks([0.5, 2, 8, 24], ["0.5", "2", "8", "24"])
        ax.set_xlabel("Outage duration (h)")
        ax.set_ylabel(METRIC[met] + " (%)")
        ax.grid(alpha=0.3)
    axes[0].legend(fontsize=7)
    fig.suptitle("Per-outage fresh sets (MIX / KC / REV at hazard 0.05/h); Wilson 95 % CI", fontsize=9)
    fig.tight_layout()
    emit("Y02", fig, o, [p])

    # Y03 paired differences vs B3F with CIs (confirmatory + outage) ----------------------------------
    p1, p2 = P / "hypothesis_tests_v4.csv", P / "outage_diff_v4.csv"
    h, od = pd.read_csv(p1), pd.read_csv(p2)
    rows = [{"label": f"{r['hypothesis'].split()[0]}: {r['metric']} {r['comparison']}", "effect_pp": r["effect_pp"],
             "ci_low_pp": r["ci95_low_pp"], "ci_high_pp": r["ci95_high_pp"], "group": r["family"]}
            for _, r in h[h["family"].isin(["confirmatory", "guardrail"])].iterrows()]
    rows += [{"label": f"{r['outage_h']:g} h: {r['metric']} {r['comparison'].replace('PROPOSED_', '')}", "effect_pp": r["effect_pp"],
              "ci_low_pp": r["ci95_low_pp"], "ci_high_pp": r["ci95_high_pp"], "group": "outage (S1/S2)"}
             for _, r in od[od["metric"].isin(["LDSR", "KC"])].iterrows()]
    d = pd.DataFrame(rows)
    fig, ax = plt.subplots(figsize=(7.5, 0.28 * len(d) + 1.2))
    y = range(len(d))[::-1]
    gc = {"confirmatory": "black", "guardrail": "#555555", "outage (S1/S2)": "#1f77b4"}
    for yi, (_, r) in zip(y, d.iterrows()):
        ax.errorbar(r["effect_pp"], yi, xerr=[[r["effect_pp"] - r["ci_low_pp"]], [r["ci_high_pp"] - r["effect_pp"]]],
                    color=gc[r["group"]], marker="o", ms=4, capsize=2)
    ax.axvline(0, color="grey", lw=0.8)
    ax.axvline(cfg["experiment_plan"]["v4"]["ni_margin_pp"], color="red", lw=0.8, ls="--", label="non-inferiority margin (+1 pp; applies to H1, G1, G2 only)")
    ax.set_yticks(list(y), d["label"], fontsize=7)
    ax.set_xlabel("Paired difference, first − second (percentage points), bootstrap 95 % CI")
    ax.legend(fontsize=7)
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    emit("Y03", fig, d, [p1, p2])
    return made


def make_tables_v4(stage: str = "v4", cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    v4 = cfg["experiment_plan"]["v4"]
    P = ROOT / "results" / "processed" / stage
    out = ROOT / "results" / "tables" / stage
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    made = []

    def emit(tid, title, df, sources, method="counts", notes=""):
        base = out / tid
        df.to_csv(f"{base}.csv", index=False)
        Path(f"{base}.md").write_text(f"### {tid}: {title}\n\n{_md(df)}\n\n{notes}\n", encoding="utf-8")
        Path(f"{base}.tex").write_text(_tex(df, f"{tid}: {title}", f"tab:{tid.lower()}"), encoding="utf-8")
        made.append({"artifact_id": tid, "outputs": [f"{base}.csv", f"{base}.md", f"{base}.tex"],
                     "sources": [str(Path(s).relative_to(ROOT)) for s in sources], "columns": list(df.columns), "method": method})
        log(f"  {tid} ({len(df)} rows)")

    # YT01 frozen policies ------------------------------------------------------------------------------
    fp = v4["frozen_policies"]
    rows = [{"system": NAME[k], "assurance floor": v.get("assurance_floor", "— (fixed rule: always step-up)"),
             "weights f/v/d/c": "/".join(f"{w:g}" for w in v["weights"][:4]) if "weights" in v else "—",
             "status-age limit (h)": f"{v['max_age_s'] / 3600:g}", "step-up / defer": f"{v['step_up']:g} / {v['defer']:g}" if "step_up" in v else "—",
             "source": "v3 variant 'floor forced: all'" if k == "PROPOSED_v04" else "v3 primary-cell calibration"}
            for k, v in fp.items()]
    src = ROOT / "config" / "experiment_plan.yaml"
    emit("YT01", "Frozen policies evaluated in v0.4 (no calibration in v0.4)", pd.DataFrame(rows), [src], "configuration",
         "All parameters were selected on v0.3 train/validation; stage v4 asserts equality with results/processed/v3/calibration.json.")

    # YT02 v0.3 original test vs v0.4 fresh ------------------------------------------------------------
    p = P / "comparison_v3_v4.csv"
    c = pd.read_csv(p)
    c["system"] = c["system"].map(NAME)
    c["metric"] = c["metric"].map(METRIC)
    c = c.rename(columns={"v3_test_rate": "v0.3 test rate", "v3_test_ci": "v0.3 test 95% CI", "v4_fresh_rate": "v0.4 fresh rate",
                          "v4_fresh_ci": "v0.4 fresh 95% CI", "v4_n": "v0.4 n"})
    emit("YT02", "Primary and guardrail metrics: v0.3 test split vs fresh v0.4 cases", c, [p, ROOT / "results" / "processed" / "v3" / "metrics_v3.csv"],
         "Wilson 95% CI", "PROPOSED_v04 has no v0.3 confirmatory test row (it was only replayed there, exploratory).")

    # YT03 hypothesis tests --------------------------------------------------------------------------------
    p = P / "hypothesis_tests_v4.csv"
    h = pd.read_csv(p)
    t = pd.DataFrame({"hypothesis": h["hypothesis"], "family": h["family"], "metric": h["metric"], "comparison": h["comparison"],
                      "first": h["rate_first"].map(pct), "second": h["rate_second"].map(pct),
                      "diff pp [95% CI]": [f"{e:+.2f} [{lo:+.2f}, {hi:+.2f}]" for e, lo, hi in zip(h["effect_pp"], h["ci95_low_pp"], h["ci95_high_pp"])],
                      "test": h["test"], "p": h["p_value"].map(lambda x: f"{x:.2g}"),
                      "p (Holm)": h["p_holm"].map(lambda x: "—" if pd.isna(x) else f"{x:.2g}"), "n": h["n"]})
    claim = json.loads((P / "claim_v4.json").read_text(encoding="utf-8"))
    emit("YT03", "v0.4 confirmatory family (H1-H3, Holm), guardrails (G1-G2, Holm) and descriptive comparisons", t, [p, P / "claim_v4.json"],
         "paired stratified bootstrap + exact McNemar / one-sided bootstrap non-inferiority; Holm",
         f"Pre-registered claim supported: **{claim['claim_supported']}** (qualified by a guardrail: {claim['qualified_by_guardrail']}).")

    # YT04 kappa bound and 8 h attribution ------------------------------------------------------------
    p = P / "kappa_bound_v4.csv"
    k = pd.read_csv(p)
    k = pd.DataFrame({"system": k["system"].map(NAME), "accepted / attempts": [f"{a} / {b}" for a, b in zip(k["k"], k["n"])],
                      "rate": k["rate"].map(pct), "95% CI": [f"[{pct(a)}, {pct(b)}]" for a, b in zip(k["ci_low"], k["ci_high"])],
                      "one-sided 95% UCB": k["ucb95_one_sided"].map(pct), "kappa": k["kappa"].map(pct),
                      "point <= kappa": k["point_le_kappa"], "UCB <= kappa": k["ucb_le_kappa"]})
    emit("YT04", "S3: stolen-key acceptance against the kappa = 10 % budget on fresh KC cases", k, [p], "Wilson")
    p = P / "outage_8h_attribution_v4.csv"
    a = pd.read_csv(p)
    emit("YT05", "S1: attribution of the 8 h outage LDSR difference, v0.3 vs B3F (legitimate offline cases, fresh 8 h set)", a,
         [p, P / "outage_8h_attribution_reasons_v4.csv"], "counts of discordant pairs by status-age band")

    # YT06 EXPLORATORY: B3F with longer status-age limits vs PROPOSED_v04 (D-44) -------------------------
    p = P / "exploratory_b3f_limit_sweep.csv"
    if p.exists():
        e = pd.read_csv(p)
        e = e[e["B3F_limit_h"].isin([3.75, 4.167, 5.0, 8.0])]
        e = pd.DataFrame({"B3F limit (h)": e["B3F_limit_h"], "metric": e["metric"].map(METRIC), "B3F": e["B3F_rate"].map(pct),
                          "B3F one-sided UCB": e["ucb95_one_sided"].map(pct), "v0.4": e["PROPOSED_v04_rate"].map(pct),
                          "v0.4 - B3F pp [95% CI]": [f"{a:+.2f} [{b:+.2f}, {c:+.2f}]" for a, b, c in
                                                     zip(e["v04_minus_B3F_pp"], e["ci95_low_pp"], e["ci95_high_pp"])]})
        emit("YT06", "EXPLORATORY (not pre-registered): B3F with longer status-age limits vs v0.4, fresh cases (exact replay)", e, [p],
             "exact replay + paired bootstrap; no multiplicity correction",
             "3.75 h is the calibrated B3F (equals the executed decisions). 4.17 h matches v0.4's revocation exposure; it was chosen "
             "on the fresh data, so the comparison is descriptive. Limits >= 5 h violate eps = 10 % (one-sided UCB).")
    return made
