"""v0.3 figures (W01-W06) and tables (WT01-WT07) from measured stage-v3 artifacts only.
Same conventions as the V/VT artifacts: 300 dpi PNG + vector PDF + the exact plotted CSV;
tables as CSV + Markdown + LaTeX."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import numpy as np
import pandas as pd

from ..config import ROOT, load_config
from ..experiments.metrics import wilson
from .generate_tables import _md, _tex, write_scenario_matrix
from .style import COLORS, MARKERS, plt, save, setup
from .v2_report import pct

SYS = ["B3", "B3F", "PROPOSED_v02", "PROPOSED"]
NAME = {"B3": "B3 Fixed freshness", "B3F": "B3F Fixed freshness + fixed step-up", "B3F_v02": "B3F v0.2 operating point",
        "PROPOSED_v02": "Proposed v0.2 (frozen)", "PROPOSED": "Proposed v0.3 (FARE + assurance floor)"}
COL = dict(COLORS, PROPOSED_v02="#9467bd", B3F_v02="#c49c94")
MRK = dict(MARKERS, PROPOSED_v02="*", B3F_v02="v")


def _err(q, scale=100):
    return [scale * (q["rate"] - q["ci_low"]), scale * (q["ci_high"] - q["rate"])]


def make_figures_v3(stage: str = "v3", cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    setup(cfg)
    v3 = cfg["experiment_plan"]["v3"]
    P = ROOT / "results" / "processed" / stage
    out = ROOT / "results" / "figures" / stage
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    made = []
    pc = v3["primary_cell"]

    def emit(fid, fig, data: pd.DataFrame, sources):
        base = out / fid
        paths = save(fig, base)
        data.to_csv(f"{base}_data.csv", index=False)
        made.append({"artifact_id": fid, "outputs": paths + [f"{base}_data.csv"], "sources": [str(Path(s).relative_to(ROOT)) for s in sources]})
        log(f"  {fid} -> {Path(paths[0]).name}")

    # W01 key-compromise acceptance vs legitimate delivery: kappa sweep + fixed points ------------------
    p = P / "tradeoff_v3.csv"
    d = pd.read_csv(p)
    d = d[d["feasible"].astype(bool)]
    ksw = d[np.isclose(d["tau"], pc["tau"]) & np.isclose(d["eps"], pc["eps"]) & d["kappa"].notna()]
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.0))
    ax = axes[0]
    for s in ("B3", "B3F", "PROPOSED"):
        g = ksw[ksw["system"] == s].sort_values("kappa")
        ax.errorbar(100 * g["KC"], 100 * g["LDSR"], xerr=[100 * (g["KC"] - g["KC_ci_low"]), 100 * (g["KC_ci_high"] - g["KC"])],
                    yerr=[100 * (g["LDSR"] - g["LDSR_ci_low"]), 100 * (g["LDSR_ci_high"] - g["LDSR"])], color=COL[s], marker=MRK[s],
                    ms=4, capsize=2, lw=1, label=NAME[s] + " (κ sweep)")
        for (kc_, ld_), gg in g.groupby([g["KC"].round(9), g["LDSR"].round(9)]):  # one label per distinct point
            ks = ",".join("none" if x >= 1 else f"{100 * x:g}" for x in sorted(gg["kappa"]))
            ax.annotate(f"κ={ks}" + ("" if ks == "none" else "%"), (100 * kc_, 100 * ld_), fontsize=6,
                        xytext=(3, 3), textcoords="offset points", color=COL[s])
    for s in ("PROPOSED_v02", "B3F_v02"):
        g = d[d["system"] == s]
        ax.errorbar(100 * g["KC"], 100 * g["LDSR"], xerr=[100 * (g["KC"] - g["KC_ci_low"]), 100 * (g["KC_ci_high"] - g["KC"])],
                    yerr=[100 * (g["LDSR"] - g["LDSR_ci_low"]), 100 * (g["LDSR_ci_high"] - g["LDSR"])], color=COL[s], marker=MRK[s],
                    ms=7, capsize=2, ls="none", label=NAME[s])
    ax.set_xlabel("Key-compromise acceptance, KC test (%)")
    ax.set_ylabel("Legitimate delivery success, MIX test (%)")
    ax.set_title(f"(a) κ sweep at τ = {100 * pc['tau']:g} %, ε = {100 * pc['eps']:g} %", fontsize=9)
    ax.legend(frameon=False, fontsize=6.5)
    ax = axes[1]
    grid = d[np.isclose(d["kappa"], pc["kappa"]) & d["system"].isin(["B3F", "PROPOSED"])]
    eps_levels = v3["eps_grid"]
    xpos = {e: i for i, e in enumerate(eps_levels)}
    for k, (s, tau) in enumerate([(s, t) for s in ("B3F", "PROPOSED") for t in v3["tau_grid"]]):
        g = grid[(grid["system"] == s) & np.isclose(grid["tau"], tau)].sort_values("eps")
        ax.errorbar(g["eps"].map(xpos) + (k - 2.5) * 0.05, 100 * g["LDSR"],
                    yerr=[100 * (g["LDSR"] - g["LDSR_ci_low"]), 100 * (g["LDSR_ci_high"] - g["LDSR"])], color=COL[s], marker=MRK[s],
                    ms=3.5, capsize=2, lw=1, alpha=[0.45, 0.75, 1.0][v3["tau_grid"].index(tau)],
                    label=f"{s} τ = {100 * tau:g} %")
    ax.set_xticks(range(len(eps_levels)), ["none" if e >= 1 else f"{100 * e:g}" for e in eps_levels])
    ax.set_xlabel("Revocation-exposure budget ε (%)")
    ax.set_ylabel("Legitimate delivery success, MIX test (%)")
    ax.set_title(f"(b) τ × ε at κ = {100 * pc['kappa']:g} %", fontsize=9)
    ax.legend(frameon=False, fontsize=6.5, ncol=2)
    fig.suptitle("W01 Security–availability operating points (held-out test; selected on validation; 95 % Wilson CI)", fontsize=10)
    fig.tight_layout()
    emit("W01", fig, d.drop(columns=["config"]), [p])

    # W02 key-compromise acceptance by device class (executed) ----------------------------------------
    p = P / "metrics_v3.csv"
    m = pd.read_csv(p)
    k = m[(m["metric"] == "key_compromise_acceptance")].copy()
    pops = ["KC test (uv devices)", "KC test (software devices)", "KC test (all devices)"]
    fig, ax = plt.subplots(figsize=(7.2, 3.6))
    w = 0.2
    for i, s in enumerate(SYS):
        q = k[k["system"] == s].set_index("population").reindex(pops)
        ax.bar(np.arange(len(pops)) + (i - 1.5) * w, 100 * q["rate"], w, yerr=_err(q), capsize=2, color=COL[s], label=NAME[s])
    ax.set_xticks(range(len(pops)), ["UV-capable devices", "Software-only devices", "All devices"])
    ax.set_ylabel("Key-compromise acceptance (%)")
    ax.set_title("W02 Primary-key compromise accepted offline, by recipient device (KC test, executed)")
    ax.legend(frameon=False, fontsize=7)
    emit("W02", fig, k, [p])

    # W03 correlated compromise ----------------------------------------------------------------------------
    p = P / "corr_v3.csv"
    co = pd.read_csv(p)
    fig, ax = plt.subplots(figsize=(5.6, 3.8))
    for s in SYS:
        q = co[co["system"] == s].groupby("p_uv_given_key", as_index=False).agg(k=("k", "sum"), n=("n", "sum"))
        q[["rate", "ci_low", "ci_high"]] = [wilson(int(a), int(b)) for a, b in zip(q["k"], q["n"])]
        ax.errorbar(100 * q["p_uv_given_key"], 100 * q["rate"], yerr=_err(q), color=COL[s], marker=MRK[s], ms=4, capsize=2,
                    lw=1.1, label=NAME[s])
    ax.set_xlabel("P(second factor also usable | primary key stolen) (%)")
    ax.set_ylabel("UAR under key compromise (%)")
    ax.set_title("W03 Correlated primary-key / second-factor compromise (UV devices)", fontsize=9)
    ax.legend(frameon=False, fontsize=7)
    emit("W03", fig, co, [p])

    # W04 outage duration --------------------------------------------------------------------------------
    p = P / "outage_v3.csv"
    od = pd.read_csv(p)
    levels = sorted(od["outage_h"].unique())
    pos = {v: i for i, v in enumerate(levels)}
    fig, axes = plt.subplots(1, 3, figsize=(12, 3.6))
    for ax, met, lab in ((axes[0], "LDSR", "Legitimate delivery success (%)"), (axes[1], "UAR", "Unauthorized acceptance, MIX (%)"),
                         (axes[2], "KC", "Key-compromise acceptance, KC (%)")):
        for i, s in enumerate(SYS):
            q = od[(od["system"] == s) & (od["metric"] == met)].sort_values("outage_h")
            ax.errorbar(q["outage_h"].map(pos) + (i - 1.5) * 0.07, 100 * q["rate"], yerr=_err(q), color=COL[s], marker=MRK[s],
                        ms=3.5, capsize=2, lw=1.1, label=NAME[s])
        ax.set_xticks(range(len(levels)), ["online" if v == 0 else f"{v:g}" for v in levels])
        ax.set_xlabel("Outage duration (h)")
        ax.set_ylabel(lab)
    axes[0].legend(frameon=False, fontsize=7)
    fig.suptitle("W04 Outage duration (confirmatory test execution; MIX and KC test splits)", fontsize=10)
    fig.tight_layout()
    emit("W04", fig, od, [p])

    # W05 forest: confirmatory + sensitivity differences ------------------------------------------------
    ph, ps = P / "hypothesis_tests_v3.csv", P / "sensitivity_diff_v3.csv"
    h = pd.read_csv(ph)
    h = h[h["family"] == "confirmatory"]
    sd = pd.read_csv(ps)
    rows = [{"label": f"{r.hypothesis}: {r.comparison}", "effect_pp": r.effect_pp, "lo": r.ci95_low_pp, "hi": r.ci95_high_pp,
             "group": "confirmatory (executed test)"} for r in h.itertuples()]
    order = v3["sensitivity_conditions"]
    for comp in ("B3F", "PROPOSED_v02"):
        for cond in order:
            q = sd[(sd["condition"] == cond) & (sd["comparator"] == comp)]
            for r in q.itertuples():
                rows.append({"label": f"LDSR vs {comp}: {cond}", "effect_pp": r.LDSR_diff_pp, "lo": r.LDSR_ci_low_pp,
                             "hi": r.LDSR_ci_high_pp, "group": f"sensitivity LDSR vs {comp}"})
                rows.append({"label": f"UAR vs {comp}: {cond}", "effect_pp": r.UAR_diff_pp, "lo": r.UAR_ci_low_pp,
                             "hi": r.UAR_ci_high_pp, "group": f"sensitivity UAR vs {comp}"})
    fd = pd.DataFrame(rows)
    groups = list(dict.fromkeys(fd["group"]))
    fig, axes = plt.subplots(1, len(groups), figsize=(3.2 * len(groups), 0.3 * max(len(order), len(h)) + 1.8))
    for ax, gname in zip(np.atleast_1d(axes), groups):
        g = fd[fd["group"] == gname]
        y = np.arange(len(g))[::-1]
        ax.errorbar(g["effect_pp"], y, xerr=[g["effect_pp"] - g["lo"], g["hi"] - g["effect_pp"]], fmt="o", ms=4, capsize=2,
                    color=COL["PROPOSED"])
        ax.axvline(0, color="black", lw=0.8)
        ax.set_yticks(y, [l.split(": ", 1)[1] if gname != groups[0] else l for l in g["label"]], fontsize=6.5)
        ax.set_title(gname, fontsize=8)
        ax.set_xlabel("difference, v0.3 − comparator (pp)", fontsize=7)
    fig.suptitle("W05 Paired differences with 95 % bootstrap CI (confirmatory family and frozen-policy sensitivity)", fontsize=10)
    fig.tight_layout()
    emit("W05", fig, fd.rename(columns={"lo": "ci_low_pp", "hi": "ci_high_pp"}), [ph, ps])

    # W06 pre-specified variants --------------------------------------------------------------------------
    p = P / "variants_v3.csv"
    vt = pd.read_csv(p)
    vt = vt[vt["feasible"].astype(bool)]
    fig, ax = plt.subplots(figsize=(6.4, 4.2))
    cmap = plt.get_cmap("tab10")
    for i, r in enumerate(vt.itertuples()):
        ax.errorbar(100 * r.test_KC, 100 * r.test_LDSR, xerr=[[100 * (r.test_KC - r.KC_ci_low)], [100 * (r.KC_ci_high - r.test_KC)]],
                    yerr=[[100 * (r.test_LDSR - r.LDSR_ci_low)], [100 * (r.LDSR_ci_high - r.test_LDSR)]], fmt="o", ms=5, capsize=2,
                    color=cmap(i), label=r.variant)
    ax.set_xlabel("Key-compromise acceptance, KC test (%)")
    ax.set_ylabel("Legitimate delivery success, MIX test (%)")
    ax.set_title("W06 Pre-specified variants at the primary cell (each calibrated; test replay)", fontsize=9)
    ax.legend(frameon=False, fontsize=6.5)
    emit("W06", fig, vt[["variant", "assurance_floor", "test_KC", "test_LDSR", "KC_ci_low", "KC_ci_high", "LDSR_ci_low",
                         "LDSR_ci_high"]], [p])
    return made


def make_tables_v3(stage: str = "v3", cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    v3 = cfg["experiment_plan"]["v3"]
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

    # WT01 operating points --------------------------------------------------------------------------
    pc = P / "calibration.json"
    calib = json.loads(pc.read_text(encoding="utf-8"))
    c0 = calib["primary"]
    rows = []
    for name, sel, kind in (("PROPOSED v0.3", calib["proposed"][c0], "P"), ("B3F", calib["b3f"][c0], "F"), ("B3", calib["b3"][c0], "B"),
                            ("PROPOSED v0.2 (frozen)", calib["v02"], "P"), ("B3F v0.2 point", calib["b3f_v02"], "F")):
        if not sel.get("feasible", True):
            rows.append({"system": name, "feasible": False})
            continue
        bnd = lambda k: pct(sel.get(f"val_{k}")) + (f" ({pct(sel[f'val_{k}_bound'])})" if f"val_{k}_bound" in sel else "")
        rows.append({"system": name, "assurance floor": sel.get("assurance_floor", "none") if kind == "P" else "—",
                     "weights (f, v, d, c, f*v)": json.dumps(sel.get("weights")) if kind == "P" else "—",
                     "status-age limit (min)": sel["max_age_s"] // 60,
                     "step-up / defer": f"{sel['step_up']:g} / {sel['defer']:g}" if kind == "P" else "—",
                     "fixed step-up rule": sel.get("rule", "—") if kind == "F" else "—",
                     "val UAR (bound)": bnd("UAR"), "val exposure (bound)": bnd("EXP"), "val KC (bound)": bnd("KC"),
                     "val LDSR": pct(sel.get("val_LDSR"))})
    emit("WT01", f"Calibrated operating points at the primary cell (τ|ε|κ = {c0}); values in %", pd.DataFrame(rows), [pc],
         method="validation selection", notes="Bounds: one-sided 95 % Wilson upper bounds used for feasibility (D-29, D-34). "
         "v0.2 points were selected without a key-compromise constraint (their val KC is not defined).")

    # WT02 executed test metrics ---------------------------------------------------------------------
    pm = P / "metrics_v3.csv"
    m = pd.read_csv(pm)
    cols = [("LDSR", "MIX test (operational)", "LDSR"), ("LDSR", "MIX test (uv devices)", "LDSR UV devices"),
            ("LDSR", "MIX test (software devices)", "LDSR software devices"), ("UAR", "MIX test (operational)", "UAR"),
            ("revocation_exposure", "REV test (enriched)", "revocation exposure"),
            ("key_compromise_acceptance", "KC test (all devices)", "KC acceptance")]   # per-device KC rates: W02 only
    rows = []
    for s in SYS:
        r = {"system": s}
        for met, pop, lab in cols:
            q = m[(m["system"] == s) & (m["metric"] == met) & (m["population"] == pop)]
            r[lab] = "—" if q.empty else pct(q["rate"].iloc[0], q["ci_low"].iloc[0], q["ci_high"].iloc[0])
        rows.append(r)
    emit("WT02", "v0.2 vs v0.3 vs baselines at the primary cell: confirmatory test execution, % [Wilson 95 % CI]",
         pd.DataFrame(rows), [pm], method="Wilson 95 % CI",
         notes="MIX/REV test cases are identical to stage v2; KC = key-compromise test split (untargeted values, independent "
               "UV model P = 0.10). PROPOSED_v02 = v0.2 operating point re-executed on the same cases.")

    # WT03 hypothesis tests ------------------------------------------------------------------------
    ph = P / "hypothesis_tests_v3.csv"
    h = pd.read_csv(ph)
    keep = ["hypothesis", "family", "comparison", "cell", "PROPOSED_rate", "comparator_rate", "effect_pp", "ci95_low_pp",
            "ci95_high_pp", "p_value", "p_holm", "discordant_first_only", "discordant_second_only", "n"]
    emit("WT03", "Hypothesis tests (paired; stratified bootstrap CI, exact McNemar p, Holm within family)", h[keep], [ph],
         method="paired bootstrap + McNemar + Holm")

    # WT04 variants ---------------------------------------------------------------------------------
    pv, pj = P / "variants_v3.csv", P / "stale_value_decision.json"
    vt = pd.read_csv(pv)
    dec = json.loads(pj.read_text(encoding="utf-8"))
    keep = [c for c in ("variant", "feasible", "assurance_floor", "weights", "max_age_s", "step_up", "defer", "test_UAR", "test_EXP",
                        "test_KC_uv", "test_KC_software", "LDSR_diff_vs_v03_pp", "LDSR_ci_low_pp", "LDSR_ci_high_pp", "LDSR_p_holm",
                        "KC_diff_vs_v03_pp", "KC_ci_low_pp", "KC_ci_high_pp", "KC_p_holm") if c in vt]
    emit("WT04", "Pre-specified variants at the primary cell (each calibrated; test replay; differences vs v0.3)", vt[keep], [pv, pj],
         method="paired bootstrap + McNemar + Holm (variant family)",
         notes=f"Staleness × value rule (D-36): selected w_fv = {dec.get('w_stale_value_selected')}, keep in claimed model = "
               f"{dec['keep_in_claimed_model']}.")

    # WT05 sensitivity absolute rates ---------------------------------------------------------------
    ps = P / "sensitivity_v3.csv"
    s5 = pd.read_csv(ps)
    rows = []
    for cond in v3["sensitivity_conditions"]:
        q = s5[s5["condition"] == cond]
        r = {"condition": cond}
        for s in SYS:
            z = q[q["system"] == s]
            if len(z):
                z = z.iloc[0]
                r[s] = f"{pct(z['UAR_rate'])} / {pct(z['LDSR_rate'])} / {pct(z['revocation_exposure_rate'])}"
        rows.append(r)
    emit("WT05", "Sensitivity conditions: UAR / LDSR / revocation exposure (%) per system (frozen primary-cell policies)",
         pd.DataFrame(rows), [ps], method="rates; CIs in sensitivity_v3.csv",
         notes="Each condition changes ONE assumption (v2 sensitivity definitions); outage_* fix the outage length.")

    # WT06 scenario matrix --------------------------------------------------------------------------
    pf = P / "scenario_matrix_long.csv"
    f = pd.read_csv(pf)
    piv = f.groupby(["family", "system"])["verdict"].agg(lambda s: "/".join(f"{k}:{v}" for k, v in s.value_counts().items())).unstack()
    emit("WT06", "S01–S20 scenario verdicts with real QR PNG transport (counts)", piv.reset_index(), [pf], method="counts",
         notes=f"FAIL total: {int((f['verdict'] == 'FAIL').sum())}.")
    write_scenario_matrix(stage, P)

    # WT07 assumptions register ---------------------------------------------------------------------
    sc, wl = cfg["scenarios"], cfg["workload"]
    ks = v3["key_compromise_set"]
    rows = [
        ("attack rate / mix (operational MIX)", f"{sc['attack_rate']} / {json.dumps(sc['attack_mix'])}", "assumption (synthetic)", "W05 sensitivity"),
        ("attacker value targeting α (MIX)", sc["attacker_value_targeting_alpha"], "assumption (synthetic)", "W05 alpha_0"),
        ("KC set: every attempt a primary-key compromise, α = 0", json.dumps(ks["overrides"]), "design choice (constraint + evaluation)", "κ grid (W01)"),
        ("P(UV key stolen | key stolen), MIX and KC", sc["uv_compromise_given_key_compromise"], "assumption (independent model)", "W03 CORR grid"),
        ("UV-capable device share", wl["device_classes"]["uv"], "assumption (synthetic)", "— (KC by device in W02)"),
        ("revocation hazard: operational / REV", f"{sc['revocation']['hazard_per_hour']}/h / "
         f"{cfg['experiment_plan']['v2']['revocation_set']['revocation_hazard_per_hour']}/h", "assumption / design choice", "—"),
        ("outage durations (h)", json.dumps(sc["outage_hours"]), "assumption (synthetic)", "W04, outage_* conditions"),
        ("κ primary = 10 %", v3["primary_cell"]["kappa"], "a-priori policy choice (D-34)", "κ grid (W01)"),
        ("decisions, rates", "—", "MEASURED (protocol execution on this PC)", "all W/WT artifacts"),
    ]
    emit("WT07", "Assumptions register (v0.3): synthetic inputs vs measured outputs",
         pd.DataFrame(rows, columns=["parameter", "value", "kind", "varied in"]),
         [ROOT / "config" / "scenarios.yaml", ROOT / "config" / "workload.yaml", ROOT / "config" / "experiment_plan.yaml"],
         method="configuration")
    return made
