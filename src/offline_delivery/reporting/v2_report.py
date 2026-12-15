"""v0.2 figures (V01-V08) and tables (VT01-VT08) from measured stage-v2 artifacts only.
Same conventions as F/T artifacts: 300 dpi PNG + vector PDF + the exact plotted CSV;
tables as CSV + Markdown + LaTeX."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import numpy as np
import pandas as pd

from ..config import ROOT, load_config
from .generate_tables import _md, _tex, write_scenario_matrix
from .style import COLORS, LABELS, MARKERS, plt, save, setup

SYS6 = ["B1", "B2", "B3", "B3F", "PROPOSED", "PROPOSED_v01"]
COLORS.setdefault("PROPOSED_v01", "#9467bd")
MARKERS.setdefault("PROPOSED_v01", "*")
LABELS.update({"PROPOSED": "Proposed (FARE v0.2)", "PROPOSED_v01": "Proposed v0.1 operating point",
               "B3F": "B3F Fixed freshness + fixed step-up"})


def pct(r, lo=None, hi=None) -> str:
    if r is None or (isinstance(r, float) and np.isnan(r)):
        return "—"
    s = f"{100 * r:.1f}"
    return s if lo is None or (isinstance(lo, float) and np.isnan(lo)) else f"{s} [{100 * lo:.1f}, {100 * hi:.1f}]"


def make_figures_v2(stage: str = "v2", cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    setup(cfg)
    v2 = cfg["experiment_plan"]["v2"]
    P, R = ROOT / "results" / "processed" / stage, ROOT / "results" / "raw" / stage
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

    # V01 security-availability trade-off ------------------------------------------------------
    p = P / "tradeoff_v2.csv"
    d = pd.read_csv(p)
    d = d[d["feasible"].astype(bool)]
    eps_levels = v2["eps_grid"]
    xpos = {e: i for i, e in enumerate(eps_levels)}
    taus = v2["tau_grid"]
    fig, axes = plt.subplots(2, len(taus), figsize=(3.3 * len(taus), 5.6), sharey="row")
    for c, tau in enumerate(taus):
        for k, s in enumerate(["B3", "B3F", "PROPOSED"]):
            g = d[(d["system"] == s) & np.isclose(d["tau"], tau)].sort_values("eps")
            if g.empty:
                continue
            x = g["eps"].map(xpos) + (k - 1) * 0.08
            axes[0, c].errorbar(x, 100 * g["LDSR"], yerr=[100 * (g["LDSR"] - g["LDSR_ci_low"]), 100 * (g["LDSR_ci_high"] - g["LDSR"])],
                                color=COLORS[s], marker=MARKERS[s], ms=4, capsize=2, lw=1.2, label=LABELS[s])
            axes[1, c].errorbar(x, 100 * g["EXP"], yerr=[100 * (g["EXP"] - g["EXP_ci_low"]), 100 * (g["EXP_ci_high"] - g["EXP"])],
                                color=COLORS[s], marker=MARKERS[s], ms=4, capsize=2, lw=1.2)
        v = d[(d["system"] == "PROPOSED_v01") & np.isclose(d["tau"], tau)]
        if len(v):
            for row, col in ((0, "LDSR"), (1, "EXP")):
                axes[row, c].scatter([xpos[1.0] + 0.25], 100 * v[col], color=COLORS["PROPOSED_v01"], marker="*", s=90, zorder=5,
                                     label=LABELS["PROPOSED_v01"] if row == 0 else None)
        axes[1, c].plot(range(len(eps_levels)), [100 * e for e in eps_levels], ls=":", color="black", lw=1, label="budget ε")
        for r_ in (0, 1):
            axes[r_, c].set_xticks(range(len(eps_levels)), ["none" if e >= 1 else f"{100 * e:g}" for e in eps_levels])
        axes[0, c].set_title(f"UAR budget τ = {100 * tau:g} %")
        axes[1, c].set_xlabel("Revocation-exposure budget ε (%)")
    axes[0, 0].set_ylabel("Legitimate delivery success (%)")
    axes[1, 0].set_ylabel("Achieved revocation exposure (%)")
    hl = {}
    for a in axes[0]:  # the v0.1 point appears only in the panel whose τ it satisfies
        for h, l in zip(*a.get_legend_handles_labels()):
            hl.setdefault(l, h)
    axes[0, 0].legend(hl.values(), hl.keys(), frameon=False, fontsize=7)
    axes[1, 0].legend(frameon=False, fontsize=7)
    fig.suptitle("V01 Security–availability trade-off (held-out test; operating points selected on validation)", fontsize=10)
    fig.tight_layout()
    emit("V01", fig, d.drop(columns=["config"]), [p])

    # V02 freshness limit x defer threshold ------------------------------------------------------
    p = P / "grid_v2.csv"
    g = pd.read_csv(p)
    if len(g):
        ages = sorted(g["max_age_min"].unique())
        des = sorted(g["defer"].unique())
        fig, axes = plt.subplots(1, 3, figsize=(12, 3.6))
        for ax, (col, lab) in zip(axes, (("UAR", "UAR (%)"), ("EXP", "Revocation exposure (%)"), ("LDSR", "LDSR (%)"))):
            M = g.pivot(index="max_age_min", columns="defer", values=col).reindex(index=ages, columns=des)
            im = ax.imshow(100 * M.to_numpy(), aspect="auto", origin="lower", cmap="viridis")
            ax.set_xticks(range(len(des)), [f"{x:g}" for x in des], rotation=90, fontsize=7)
            ax.set_yticks(range(len(ages)), [f"{a / 60:g}" for a in ages])
            ax.set_xlabel("FARE defer threshold")
            ax.set_ylabel("Signed status-age limit (h)")
            fig.colorbar(im, ax=ax, label=lab)
            s_ = g[g["selected"].astype(bool)]
            if len(s_):
                ax.scatter([des.index(s_["defer"].iloc[0])], [ages.index(s_["max_age_min"].iloc[0])], marker="s", s=80,
                           facecolors="none", edgecolors="red", lw=1.5)
        tau, eps = v2["tau_primary"], v2["eps_primary"]
        bad = g[(g["UAR"] > tau) | (g["EXP"] > eps)]
        axes[2].scatter([des.index(x) for x in bad["defer"]], [ages.index(a) for a in bad["max_age_min"]], marker="x", s=12,
                        color="white", lw=0.8, label=f"violates τ={100 * tau:g} % or ε={100 * eps:g} % on test")
        axes[2].legend(frameon=False, fontsize=7, loc="upper center", bbox_to_anchor=(0.5, -0.32))
        fig.suptitle("V02 FARE v0.2: freshness limit × defer threshold (selected weights; red box = selected; test replay)", fontsize=10)
        fig.tight_layout()
        emit("V02", fig, g, [p])

    # V03 stale-status revocation exposure --------------------------------------------------------
    p = P / "f04_v2.csv"
    f4 = pd.read_csv(p)
    d = f4[f4["metric"] == "revocation_exposure"]
    levels = sorted(d["status_age_min"].unique())
    pos = {v: i for i, v in enumerate(levels)}
    fig, ax = plt.subplots(figsize=(6, 3.6))
    for k, s in enumerate(SYS6):
        q = d[d["system"] == s].sort_values("status_age_min")
        if q.empty:
            continue
        ax.errorbar(q["status_age_min"].map(pos) + (k - 2.5) * 0.06, 100 * q["rate"],
                    yerr=[100 * (q["rate"] - q["ci_low"]), 100 * (q["ci_high"] - q["rate"])], color=COLORS[s], marker=MARKERS[s],
                    ms=4, capsize=2, lw=1.2, label=LABELS[s])
    ax.set_xticks(range(len(levels)), [str(v) for v in levels])
    ax.set_xlabel("Signed snapshot age at decision (min); outage 2 h, elapsed 30 min fixed")
    ax.set_ylabel("Revocation exposure (%)")
    ax.set_title("V03 Authorization of orders revoked after the last snapshot (designed F04, hazard 0.05/h)")
    ax.legend(frameon=False, fontsize=7, ncol=2)
    emit("V03", fig, d, [p])

    # V04 correlated compromise --------------------------------------------------------------------
    p = P / "corr_v2.csv"
    co = pd.read_csv(p)
    fig, ax = plt.subplots(figsize=(5.6, 3.6))
    for s in SYS6:
        q = co[co["system"] == s].sort_values("p_uv_given_key")
        if q.empty:
            continue
        ax.errorbar(100 * q["p_uv_given_key"], 100 * q["rate"], yerr=[100 * (q["rate"] - q["ci_low"]), 100 * (q["ci_high"] - q["rate"])],
                    color=COLORS[s], marker=MARKERS[s], ms=4, capsize=2, lw=1.0, label=LABELS[s])
    ax.set_xlabel("P(second factor also usable | primary key stolen) (%)")
    ax.set_ylabel("UAR under key compromise (%)")
    ax.set_title("V04 Correlated primary-key / second-factor compromise (UV devices)")
    ax.legend(frameon=False, fontsize=7)
    emit("V04", fig, co, [p])

    # V05 sensitivity forest ---------------------------------------------------------------------------
    p = P / "sensitivity_diff_v2.csv"
    sd = pd.read_csv(p)
    order = list(v2["sensitivity"]["conditions"])
    sd = sd.set_index("condition").reindex([c for c in order if c in set(sd["condition"])]).reset_index()
    fig, axes = plt.subplots(1, 2, figsize=(9, 0.32 * len(sd) + 1.4), sharey=True)
    y = np.arange(len(sd))[::-1]
    for ax, m, lab in ((axes[0], "LDSR", "LDSR difference PROPOSED − B3F (pp)"), (axes[1], "UAR", "UAR difference PROPOSED − B3F (pp)")):
        ax.errorbar(sd[f"{m}_diff_pp"], y, xerr=[sd[f"{m}_diff_pp"] - sd[f"{m}_ci_low_pp"], sd[f"{m}_ci_high_pp"] - sd[f"{m}_diff_pp"]],
                    fmt="o", color=COLORS["PROPOSED"], ms=4, capsize=2)
        ax.axvline(0, color="black", lw=0.8)
        ax.set_xlabel(lab)
    axes[0].set_yticks(y, sd["condition"])
    fig.suptitle("V05 Sensitivity to threat-model assumptions (policies frozen at the primary cell; 95 % CI)", fontsize=10)
    fig.tight_layout()
    emit("V05", fig, sd, [p])

    # V06 outage duration ----------------------------------------------------------------------------
    p = P / "outage_v2.csv"
    od = pd.read_csv(p)
    levels = sorted(od["outage_h"].unique())
    pos = {v: i for i, v in enumerate(levels)}
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.6))
    for ax, m, lab in ((axes[0], "UAR", "Unauthorized acceptance (%)"), (axes[1], "LDSR", "Legitimate delivery success (%)")):
        for k, s in enumerate(SYS6):
            q = od[(od["system"] == s) & (od["metric"] == m)].sort_values("outage_h")
            if q.empty:
                continue
            ax.errorbar(q["outage_h"].map(pos) + (k - 2.5) * 0.06, 100 * q["rate"], yerr=[100 * (q["rate"] - q["ci_low"]),
                        100 * (q["ci_high"] - q["rate"])], color=COLORS[s], marker=MARKERS[s], ms=3.5, capsize=2, lw=1.1,
                        label=LABELS[s])
        ax.set_xticks(range(len(levels)), ["online" if v == 0 else f"{v:g}" for v in levels])
        ax.set_xlabel("Outage duration (h)")
        ax.set_ylabel(lab)
    axes[1].legend(frameon=False, fontsize=7)
    fig.suptitle("V06 Outage duration (confirmatory test execution, operational mix)", fontsize=10)
    fig.tight_layout()
    emit("V06", fig, od, [p])

    # V07 SAR throughput -----------------------------------------------------------------------------
    p = R / "bench_f12_sar_throughput.csv"
    p01 = ROOT / "results" / "raw" / "main" / "bench_f12_sar_throughput.csv"
    t = pd.read_csv(p)
    fig, ax = plt.subplots(figsize=(5.6, 3.6))
    for mode, st in (("per_event", "-"), ("batched", "-")):
        q = t[t["mode"] == mode].sort_values("queued_events")
        ax.plot(q["queued_events"], q["events_per_s"], marker="o" if mode == "per_event" else "s", ls=st,
                label=f"v0.2 {mode.replace('_', '-')}" + (f" (batch {int(q['batch_size'].iloc[0])})" if mode == "batched" else ""))
    data = t[["queued_events", "mode", "batch_size", "events_per_s", "ms_per_event", "correct"]].assign(version="v0.2")
    src = [p]
    if p01.exists():
        h = pd.read_csv(p01)
        ax.plot(h["queued_events"], h["events_per_s"], marker="x", ls="--", color="gray", label="v0.1 per-event (no indexes)")
        data = pd.concat([data, h[["queued_events", "events_per_s"]].assign(mode="per_event", version="v0.1")])
        src.append(p01)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlabel("Queued handover events")
    ax.set_ylabel("Reconciled events / s")
    ax.set_title("V07 SAR throughput (SQLite synchronous=FULL, mixed queue)")
    ax.legend(frameon=False, fontsize=7)
    emit("V07", fig, data, src)

    # V08 batch size sweep -----------------------------------------------------------------------------
    p = R / "bench_f12b_sar_batch_sweep.csv"
    if p.exists():
        b = pd.read_csv(p)
        fig, ax = plt.subplots(figsize=(5.2, 3.4))
        ax.plot(b["batch_size"], b["events_per_s"], marker="o", color=COLORS["PROPOSED"])
        ax.set_xscale("log")
        ax.set_xlabel("Group-commit batch size (events / transaction)")
        ax.set_ylabel("Reconciled events / s")
        ax.set_title(f"V08 Group commit: throughput vs batch size ({int(b['queued_events'].iloc[0]):,} events)")
        emit("V08", fig, b, [p])
    return made


def make_tables_v2(stage: str = "v2", cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    v2 = cfg["experiment_plan"]["v2"]
    P, R = ROOT / "results" / "processed" / stage, ROOT / "results" / "raw" / stage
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

    # VT01 calibrated configurations ------------------------------------------------------------
    pc = P / "calibration.json"
    calib = json.loads(pc.read_text(encoding="utf-8"))
    c0 = calib["primary"]
    rows = []
    for name, sel, kind in (("PROPOSED (FARE v0.2)", calib["proposed"][c0], "P"), ("B3F", calib["b3f"][c0], "F"),
                            ("B3", calib["b3"][c0], "B"), ("PROPOSED v0.1 (frozen)", calib["v01"], "P")):
        if not sel.get("feasible", True):
            rows.append({"system": name, "feasible": False})
            continue
        rows.append({"system": name, "weights (f, v, d, c, f*v)": json.dumps(sel.get("weights")) if kind == "P" else "—",
                     "status-age limit (min)": sel["max_age_s"] // 60, "step-up / defer": f"{sel['step_up']:g} / {sel['defer']:g}" if kind == "P" else "—",
                     "fixed step-up rule": sel.get("rule", "—") if kind == "F" else "—",
                     "val UAR (bound)": pct(sel.get("val_UAR")) + (f" ({pct(sel['val_UAR_bound'])})" if "val_UAR_bound" in sel else ""),
                     "val exposure (bound)": pct(sel.get("val_EXP")) + (f" ({pct(sel['val_EXP_bound'])})" if "val_EXP_bound" in sel else ""),
                     "val LDSR": pct(sel.get("val_LDSR"))})
    emit("VT01", f"Calibrated operating points at the primary cell (τ|ε = {c0}); values in %", pd.DataFrame(rows), [pc],
         method="validation selection", notes="Bounds are one-sided 95 % Wilson upper bounds used for feasibility (D-29). "
         "v0.1 was selected with point-estimate UAR only and no exposure constraint.")

    # VT02 original vs improved: confirmatory test metrics -----------------------------------------
    pm = P / "metrics_v2.csv"
    m = pd.read_csv(pm)
    cols = [("UAR", "MIX test (operational)", "UAR"), ("LDSR", "MIX test (operational)", "LDSR"),
            ("LDSR_final", "MIX test (operational)", "LDSR after SAR"), ("deferral_legit", "MIX test (operational)", "legit deferral"),
            ("revocation_exposure", "REV test (enriched)", "revocation exposure (REV)"),
            ("value_weighted_exposure", "REV test (enriched)", "value-weighted exposure (REV)"),
            ("revocation_exposure", "MIX test (operational)", "revocation exposure (MIX, k/n)")]
    rows = []
    for s in SYS6:
        r = {"system": s}
        for met, pop, lab in cols:
            q = m[(m["system"] == s) & (m["metric"] == met) & (m["population"] == pop)]
            if q.empty:
                r[lab] = "—"
            elif lab.endswith("k/n)"):
                r[lab] = f"{pct(q['rate'].iloc[0])} ({int(q['k'].iloc[0])}/{int(q['n'].iloc[0])})"
            else:
                r[lab] = pct(q["rate"].iloc[0], q["ci_low"].iloc[0], q["ci_high"].iloc[0])
        rows.append(r)
    emit("VT02", "Original (v0.1) vs improved (v0.2) and baselines: confirmatory test execution, % [Wilson 95 % CI]",
         pd.DataFrame(rows), [pm], method="Wilson 95 % CI",
         notes="MIX = operational mix test split (same cases as v0.1 main); REV = revocation-enriched test split "
               "(designed hazard 0.05/h). PROPOSED_v01 = v0.1 operating point re-executed on the same cases.")

    # VT03 hypothesis tests --------------------------------------------------------------------------
    ph = P / "hypothesis_tests_v2.csv"
    h = pd.read_csv(ph)
    keep = ["hypothesis", "family", "comparison", "cell", "PROPOSED_rate", "comparator_rate", "effect_pp", "ci95_low_pp",
            "ci95_high_pp", "p_value", "p_holm", "discordant_first_only", "discordant_second_only", "n"]
    emit("VT03", "Hypothesis tests (paired; stratified bootstrap CI, exact McNemar p, Holm within family)", h[keep], [ph],
         method="paired bootstrap + McNemar + Holm")

    # VT04 ablation ---------------------------------------------------------------------------------
    pa = P / "ablation_v2.csv"
    emit("VT04", "FARE v0.2 ablation at the primary cell (each variant re-calibrated; test replay)", pd.read_csv(pa), [pa],
         method="paired bootstrap vs full")

    # VT05 sensitivity absolute rates ----------------------------------------------------------------
    ps = P / "sensitivity_v2.csv"
    s5 = pd.read_csv(ps)
    rows = []
    for cond in v2["sensitivity"]["conditions"]:
        q = s5[s5["condition"] == cond]
        if q.empty:
            continue
        r = {"condition": cond}
        for s in SYS6:
            z = q[q["system"] == s]
            if len(z):
                z = z.iloc[0]
                r[s] = f"{pct(z['UAR_rate'])} / {pct(z['LDSR_rate'])} / {pct(z['revocation_exposure_rate'])}"
        rows.append(r)
    emit("VT05", "Sensitivity conditions: UAR / LDSR / revocation exposure (%) per system (frozen primary-cell policies)",
         pd.DataFrame(rows), [ps], method="rates; CIs in sensitivity_v2.csv",
         notes="Each condition changes ONE threat-model assumption (config/experiment_plan.yaml v2.sensitivity); "
               "exposure denominators are small except in revocation_* conditions.")

    # VT06 SAR at scale -------------------------------------------------------------------------------
    pt = R / "bench_f12_sar_throughput.csv"
    pj = R / "bench_sar_race_crash.json"
    t = pd.read_csv(pt)
    rows = [{"check": f"{int(r.queued_events):,} events, {r.mode}", "expected": f"A={r.expected_ACCEPTED} D={r.expected_DISPUTED} "
             f"R={r.expected_REJECTED} dup={r.expected_ALREADY_PROCESSED} ful={r.expected_fulfillments}",
             "observed": f"A={r.got_ACCEPTED} D={r.got_DISPUTED} R={r.got_REJECTED} dup={r.got_ALREADY_PROCESSED} ful={r.got_fulfillments}",
             "double fulfillments": r.double_fulfillments, "pass": bool(r.correct),
             "throughput": f"{r.events_per_s:.0f} ev/s ({r.ms_per_event:.2f} ms/ev)"} for r in t.itertuples()]
    j = json.loads(pj.read_text(encoding="utf-8"))
    rc, cr, bc = j["race"], j["crash"], j.get("batch_crash", {})
    rows.append({"check": f"concurrent race: {rc['packages']} packages x {rc['processes']} processes",
                 "expected": "exactly one fulfillment per package", "observed": f"{rc['packages_with_exactly_one_fulfillment']} exactly-one",
                 "double fulfillments": rc["packages_with_double_fulfillment"],
                 "pass": rc["packages_with_double_fulfillment"] == 0 and rc["packages_with_exactly_one_fulfillment"] == rc["packages"], "throughput": "—"})
    rows.append({"check": f"crash between event and fulfillment insert ({cr['trials']} trials)", "expected": "retry fulfils exactly once",
                 "observed": f"{cr['recovered_exactly_once']} recovered ({cr['process_crashes_observed']} crashes)",
                 "double fulfillments": 0, "pass": cr["recovered_exactly_once"] == cr["trials"], "throughput": "—"})
    if bc:
        rows.append({"check": f"crash inside group-commit batch ({bc['trials']} x {bc['batch_size']} events)",
                     "expected": "no partial batch visible; re-submission fulfils exactly once",
                     "observed": f"{bc['no_partial_batch_visible']} atomic, {bc['recovered_exactly_once']} recovered "
                                 f"({bc['process_crashes_observed']} crashes)", "double fulfillments": 0,
                     "pass": bc["no_partial_batch_visible"] == bc["trials"] == bc["recovered_exactly_once"], "throughput": "—"})
    emit("VT06", "Reconciliation (SAR) correctness at scale", pd.DataFrame(rows), [pt, pj], method="counts",
         notes="A=ACCEPTED, D=DISPUTED (conflict), R=REJECTED (tampered DSHR), dup=ALREADY_PROCESSED; each queue mixes 1 % "
               "duplicates, 1 % conflicting sessions and 1 % tampered records; both modes reconcile identical copies.")

    # VT07 scenario matrix --------------------------------------------------------------------------
    pf = P / "scenario_matrix_long.csv"
    f = pd.read_csv(pf)
    piv = f.groupby(["family", "system"])["verdict"].agg(lambda s: "/".join(f"{k}:{v}" for k, v in s.value_counts().items())).unstack()
    emit("VT07", "S01–S20 scenario verdicts with real QR PNG transport (counts)", piv.reset_index(), [pf], method="counts",
         notes=f"FAIL total: {int((f['verdict'] == 'FAIL').sum())}.")
    write_scenario_matrix(stage, P)

    # VT08 assumptions register -----------------------------------------------------------------------
    sc, wl = cfg["scenarios"], cfg["workload"]
    rows = [
        ("attack rate", sc["attack_rate"], "assumption (synthetic)", "sensitivity attack_rate_*"),
        ("attack mix", json.dumps(sc["attack_mix"]), "assumption (synthetic)", "sensitivity mix_*"),
        ("attacker value targeting α", sc["attacker_value_targeting_alpha"], "assumption (synthetic)", "sensitivity alpha_*"),
        ("revocation hazard (operational)", f"{sc['revocation']['hazard_per_hour']}/h", "assumption (synthetic)", "sensitivity revocation_*"),
        ("revocation hazard (REV, F04 designed sets)", f"{v2['revocation_set']['revocation_hazard_per_hour']}/h",
         "design choice (statistical power)", "—"),
        ("P(UV key stolen | key stolen), operational", sc["uv_compromise_given_key_compromise"], "assumption (independent model)",
         "V04, sensitivity correlated_compromise"),
        ("correlated model (theft share, unlock bypass, remote)", json.dumps({k: sc["compromise_model"][k] for k in
         ("device_theft_share", "unlock_bypass_given_theft", "uv_given_remote_exfiltration")}), "assumption (synthetic)", "V04 grid"),
        ("outage durations (h)", json.dumps(sc["outage_hours"]), "assumption (synthetic)", "V06, sensitivity outage_*"),
        ("package values", f"log-normal median {wl['value_distribution']['median_krw']} KRW, σ {wl['value_distribution']['sigma']}",
         "assumption (synthetic)", "—"),
        ("UV-capable device share", wl["device_classes"]["uv"], "assumption (synthetic)", "—"),
        ("decisions, rates, latencies, throughput", "—", "MEASURED (protocol execution on this PC)", "all V/VT artifacts"),
    ]
    emit("VT08", "Assumptions register: synthetic inputs vs measured outputs", pd.DataFrame(rows, columns=["parameter", "value", "kind", "varied in"]),
         [ROOT / "config" / "scenarios.yaml", ROOT / "config" / "workload.yaml"], method="configuration")
    return made
