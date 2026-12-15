"""v6 figures (X01-X05) and tables (XT01-XT07) from measured stage-v6 artifacts only.
Same conventions as earlier stages: 300 dpi PNG + vector PDF + the exact plotted CSV; tables as CSV + Markdown + LaTeX."""
from __future__ import annotations

import shutil
from pathlib import Path

import numpy as np
import pandas as pd

from ..config import ROOT, load_config
from .generate_tables import _md, _tex
from .style import COLORS, MARKERS, plt, save, setup

SYS = ["B1", "B2", "B3", "B3F", "FARE_v03", "FARE"]
NAME = {"B1": "B1 Bearer token", "B2": "B2 Signed credential", "B3": "B3 Fixed freshness + signed receipt",
        "B3F": "B3F Fixed freshness + step-up + DSHR", "FARE_v03": "FARE v0.3 (conditional floor)", "FARE": "FARE (mandatory floor)"}
COL = dict(B1=COLORS["B1"], B2=COLORS["B2"], B3=COLORS["B3"], B3F=COLORS["B3F"], FARE_v03="#9467bd", FARE=COLORS["PROPOSED"])
MRK = dict(B1=MARKERS["B1"], B2=MARKERS["B2"], B3=MARKERS["B3"], B3F=MARKERS["B3F"], FARE_v03="*", FARE=MARKERS["PROPOSED"])
MODE = {"naive": "Naive (no dedup)", "idempotent": "Event-idempotent", "no_revocation": "No revocation adjudication",
        "upload_time_revocation": "Revocation checked at upload", "full": "SAR (full)"}
MCOL = {"naive": "#d62728", "idempotent": "#ff7f0e", "no_revocation": "#bcbd22", "upload_time_revocation": "#17becf", "full": COLORS["PROPOSED"]}
LAB = {"LDSR": "Legitimate deliveries authorized (%)", "UAR": "Unauthorized acceptance (%)",
       "revoked_acceptance": "Revoked deliveries authorized offline (%)",
       "undetected_revoked_after_SAR": "Revoked deliveries fulfilled after SAR (%)", "stolen_key_acceptance": "Stolen-key attempts accepted (%)"}


def pct(x, d=1):
    return "—" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{100 * x:.{d}f}"


def _ci(r, d=1):
    return f"{pct(r['rate'], d)} [{pct(r['ci_low'], d)}, {pct(r['ci_high'], d)}]"


def make_figures_v6(stage: str = "v6", cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    setup(cfg)
    P = ROOT / "results" / "processed" / stage
    out = ROOT / "results" / "figures" / stage
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    made = []

    def emit(fid, fig, data, sources):
        base = out / fid
        paths = save(fig, base)
        data.to_csv(f"{base}_data.csv", index=False)
        made.append({"artifact_id": fid, "outputs": paths + [f"{base}_data.csv"], "sources": [str(Path(s).relative_to(ROOT)) for s in sources]})
        log(f"  {fid} -> {Path(paths[0]).name}")

    # X01 extended outage x delayed revocation ---------------------------------------------------------
    p = P / "scenario_rates_v6.csv"
    r = pd.read_csv(p)
    o = r[r["condition"].str.startswith("outage_")].copy()
    o["outage_h"] = o["condition"].str.extract(r"outage_([\d.]+)h")[0].astype(float)
    o["hazard"] = o["condition"].str.extract(r"hz([\d.]+)")[0].astype(float)
    k = r[r["condition"].str.startswith("stolen_key_") & (r["metric"] == "stolen_key_acceptance")].copy()
    k["outage_h"] = k["condition"].str.extract(r"stolen_key_([\d.]+)h")[0].astype(float)
    k["hazard"] = np.nan
    panels = [("LDSR", 0.05), ("UAR", 0.05), ("revoked_acceptance", 0.05), ("undetected_revoked_after_SAR", 0.05),
              ("stolen_key_acceptance", None), ("LDSR", 0.004)]
    fig, axes = plt.subplots(2, 3, figsize=(13, 7.2))
    data = []
    for ax, (m, hz) in zip(axes.flat, panels):
        src = k if m == "stolen_key_acceptance" else o[(o["metric"] == m) & np.isclose(o["hazard"], hz)]
        for s in SYS:
            g = src[src["system"] == s].sort_values("outage_h")
            ax.errorbar(g["outage_h"], 100 * g["rate"], yerr=[100 * (g["rate"] - g["ci_low"]), 100 * (g["ci_high"] - g["rate"])],
                        color=COL[s], marker=MRK[s], ms=4, capsize=2, lw=1, label=NAME[s])
            data.append(g.assign(panel=f"{m}|{hz}"))
        ax.set_xscale("log")
        ax.set_xticks([0.5, 2, 8, 24, 72], ["0.5", "2", "8", "24", "72"])
        ax.set_xlabel("Outage duration (h)")
        ax.set_ylabel(LAB[m], fontsize=8)
        ax.set_title(f"revocation hazard {hz}/h" if hz else "KC overrides (all attempts stolen-key)", fontsize=8)
        ax.grid(alpha=0.3)
    axes[0, 0].legend(fontsize=6.5)
    fig.suptitle("Extended outages with delayed revocation (fresh seeds, Wilson 95 % CI)", fontsize=9)
    fig.tight_layout()
    emit("X01", fig, pd.concat(data), [p])

    # X02 attack acceptance heat map: authorization attacks + compromised-courier attacks --------------
    p2 = P / "compromised_courier_v6.csv"
    att = r[r["condition"].str.startswith("attack_") & (r["metric"] == "attack_success")].copy()
    att["row"] = att["condition"].str.replace("attack_", "authorization: ")
    cc = pd.read_csv(p2)
    cc = cc[cc["attack"] != "honest"].copy()
    cc["row"] = "courier: " + cc["attack"].str.replace("_", " ")
    h = pd.concat([att[["row", "system", "rate", "ci_low", "ci_high", "n"]], cc[["row", "system", "rate", "ci_low", "ci_high", "n"]]])
    mat = h.pivot(index="row", columns="system", values="rate")[SYS]
    fig, ax = plt.subplots(figsize=(9, 0.45 * len(mat) + 1.5))
    im = ax.imshow(100 * mat.to_numpy(), cmap="Reds", vmin=0, vmax=100, aspect="auto")
    ax.grid(False)
    for i in range(mat.shape[0]):
        for j in range(mat.shape[1]):
            v = 100 * mat.iat[i, j]
            ax.text(j, i, f"{v:.1f}", ha="center", va="center", fontsize=7, color="white" if v > 60 else "black")
    ax.set_xticks(range(len(SYS)), [NAME[s].split(" (")[0] for s in SYS], rotation=25, ha="right", fontsize=7)
    ax.set_yticks(range(len(mat)), mat.index, fontsize=7)
    fig.colorbar(im, ax=ax, label="attack success (%)")
    ax.set_title("Attack success by attack class and system (identical attack instances)", fontsize=9)
    fig.tight_layout()
    emit("X02", fig, h, [p, p2])

    # X03 delayed synchronisation: revocation adjudication by SAR mode ---------------------------------
    p3 = P / "delayed_sync_v6.csv"
    b = pd.read_csv(p3)
    fig, axes = plt.subplots(1, 3, figsize=(13, 3.8))
    for ax, m, t in zip(axes, ["correct_adjudication", "undetected_revoked_before_handover", "false_dispute"],
                        ["Correct adjudication (%)", "Revoked-before-handover fulfilled (%)", "Legitimate handovers disputed (%)"]):
        # naive, idempotent and no_revocation never adjudicate revocations: their rates here are identical (asserted)
        same = [b[(b["sar_mode"] == x_) & (b["metric"] == m)].sort_values("upload_delay_h")["k"].tolist() for x_ in ("naive", "idempotent", "no_revocation")]
        assert same[0] == same[1] == same[2]
        for mode, lab in (("no_revocation", "No revocation adjudication (incl. naive, event-idempotent)"),
                          ("upload_time_revocation", MODE["upload_time_revocation"]), ("full", MODE["full"])):
            g = b[(b["sar_mode"] == mode) & (b["metric"] == m)].sort_values("upload_delay_h")
            x = g["upload_delay_h"].replace(0, 0.25)
            ax.errorbar(x, 100 * g["rate"], yerr=[100 * (g["rate"] - g["ci_low"]), 100 * (g["ci_high"] - g["rate"])],
                        color=MCOL[mode], marker="o", ms=4, capsize=2, lw=1, label=lab)
        ax.set_xscale("log")
        ax.set_xticks([0.25, 1, 24, 72], ["0", "1", "24", "72"])
        ax.set_xlabel("Upload delay after the handover (h)")
        ax.set_ylabel(t)
        ax.grid(alpha=0.3)
    axes[1].legend(fontsize=7, loc="center")
    fig.suptitle("Delayed synchronisation: revocation adjudication (Clopper-Pearson 95 % CI)", fontsize=9)
    fig.tight_layout()
    emit("X03", fig, b, [p3])

    # X04 exactly-once under conflicts/duplicates + SAR throughput --------------------------------------
    p4, p5 = P / "conflicts_v6.csv", P / "sar_performance_v6.csv"
    c = pd.read_csv(p4)
    pf = pd.read_csv(p5)
    fig, axes = plt.subplots(1, 2, figsize=(12, 4))
    scen = list(c["scenario"].unique())
    w = 0.8 / len(MODE)
    for i, mode in enumerate(MODE):
        g = c[c["sar_mode"] == mode].set_index("scenario").loc[scen]
        axes[0].bar(np.arange(len(scen)) + i * w, 100 * g["rate"], w, color=MCOL[mode], label=MODE[mode])
    axes[0].set_xticks(np.arange(len(scen)) + 0.4 - w / 2, [s.replace("_", " ") for s in scen], fontsize=7)
    axes[0].set_ylabel("Packages fulfilled more than once (%)")
    axes[0].set_ylim(0, 140)
    axes[0].set_yticks([0, 20, 40, 60, 80, 100])
    axes[0].legend(fontsize=7, loc="upper center", ncol=2)
    axes[0].grid(axis="y", alpha=0.3)
    for i, how in enumerate(("per_event", "batched")):
        g = pf[pf["commit"] == how].set_index("sar_mode").loc[list(MODE)]
        axes[1].bar(np.arange(len(MODE)) + i * 0.4, g["events_per_s"], 0.4,
                    yerr=[g["events_per_s"] - g["events_per_s_min"], g["events_per_s_max"] - g["events_per_s"]],
                    capsize=2, label=how.replace("_", "-"), color=["#1f77b4", "#aec7e8"][i])
    axes[1].set_xticks(np.arange(len(MODE)) + 0.2, [MODE[m] for m in MODE], rotation=20, ha="right", fontsize=7)
    axes[1].set_ylabel("Throughput (events/s; median, min-max)")
    axes[1].legend(fontsize=7)
    axes[1].grid(axis="y", alpha=0.3)
    fig.tight_layout()
    emit("X04", fig, pd.concat([c.assign(panel="exactly_once"), pf.assign(panel="throughput")]), [p4, p5])

    # X05 FARE vs B3F across conditions (paired differences) --------------------------------------------
    p6 = P / "scenario_diffs_v6.csv"
    dd = pd.read_csv(p6)
    dd = dd[dd["comparator"] == "B3F"].copy()
    dd["label"] = dd["condition"] + " | " + dd["metric"]
    fig, ax = plt.subplots(figsize=(8, 0.22 * len(dd) + 1.2))
    y = np.arange(len(dd))[::-1]
    cmap = {"better": COLORS["PROPOSED"], "similar": "#7f7f7f", "worse": "#d62728"}
    for yi, (_, rr) in zip(y, dd.iterrows()):
        ax.errorbar(rr["effect_pp"], yi, xerr=[[rr["effect_pp"] - rr["ci95_low_pp"]], [rr["ci95_high_pp"] - rr["effect_pp"]]],
                    color=cmap[rr["class"]], marker="o", ms=3, capsize=2)
    ax.axvline(0, color="grey", lw=0.8)
    ax.set_yticks(y, dd["label"], fontsize=6)
    ax.set_xlabel("FARE − B3F (pp), paired bootstrap 95 % CI (green = FARE better, red = worse; rule fixed in advance, before Holm)", fontsize=7)
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    emit("X05", fig, dd, [p6])
    return made


def make_tables_v6(stage: str = "v6", cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    v6 = cfg["experiment_plan"]["v6"]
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

    # XT01 systems and SAR modes
    src = ROOT / "config" / "experiment_plan.yaml"
    rows = [{"system / mode": NAME[s], "kind": "system", "definition": str(v6["systems"][s])} for s in SYS]
    rows += [{"system / mode": MODE[m], "kind": "reconciliation", "definition": m} for m in v6["sar_modes"]]
    emit("XT01", "Systems and reconciliation designs (all policies frozen; identical workloads)", pd.DataFrame(rows), [src], "configuration")

    # XT02 main condition matrix (rates with CIs, strings)
    p = P / "scenario_rates_v6.csv"
    r = pd.read_csv(p)
    keep = [("normal", "LDSR"), ("outage_2h_hz0.05", "LDSR"), ("outage_8h_hz0.05", "LDSR"), ("outage_24h_hz0.05", "LDSR"),
            ("outage_8h_hz0.05", "revoked_acceptance"), ("outage_8h_hz0.05", "undetected_revoked_after_SAR"),
            ("outage_24h_hz0.05", "undetected_revoked_after_SAR"), ("outage_8h_hz0.05", "UAR"),
            ("stolen_key_2h", "stolen_key_acceptance"), ("stolen_key_8h", "stolen_key_acceptance")]
    t = []
    for cond, m in keep:
        row = {"condition": cond, "metric": m}
        for s in SYS:
            q = r[(r["condition"] == cond) & (r["metric"] == m) & (r["system"] == s)]
            row[s] = _ci(q.iloc[0]) if len(q) else "—"
        t.append(row)
    emit("XT02", "Key rates (%) under normal and disrupted conditions, Wilson 95 % CI", pd.DataFrame(t), [p], "Wilson",
         "Full per-condition rates: results/processed/v6/scenario_rates_v6.csv.")

    # XT03 classification (FARE vs comparators)
    p = P / "classification_summary_v6.csv"
    sm = pd.read_csv(p)
    cnt = sm.groupby(["part", "comparator", "class"]).size().unstack(fill_value=0).reindex(columns=["better", "similar", "worse"], fill_value=0)
    ah = sm.groupby(["part", "comparator", "class_after_holm"]).size().unstack(fill_value=0).reindex(columns=["better", "worse"], fill_value=0)
    cnt = cnt.join(ah.add_suffix(" after Holm")).reset_index()
    emit("XT03", "Where FARE is better / similar / worse (pre-specified rule; counts of condition x metric comparisons)",
         cnt, [p], "paired bootstrap CI / exact tests, Holm",
         "A = end-to-end conditions; B = delayed synchronisation (FARE deploys full SAR); C = conflicts/duplicates; "
         "D = compromised courier. Every comparison is listed in classification_summary_v6.csv.")

    # XT04 delayed sync tests
    p = P / "delayed_sync_tests_v6.csv"
    d = pd.read_csv(p)
    emit("XT04", "Delayed synchronisation: correct revocation adjudication, full SAR vs simpler reconciliation", pd.DataFrame({
        "upload delay (h)": d["upload_delay_h"], "comparator": d["comparator"].map(MODE),
        "SAR correct (%)": d["full_correct"].map(pct), "comparator correct (%)": d["comparator_correct"].map(pct),
        "diff (pp)": d["diff_pp"].round(1), "SAR-only / comparator-only": [f"{a} / {b}" for a, b in zip(d["full_only"], d["comparator_only"])],
        "p (Holm)": d["p_holm"].map(lambda x: f"{x:.2g}")}), [p], "exact McNemar, Holm")

    # XT05 conflicts, duplicates, crash
    p, pc = P / "conflicts_v6.csv", P / "crash_recovery_v6.csv"
    c = pd.read_csv(p)
    t = pd.DataFrame({"scenario": c["scenario"], "reconciliation": c["sar_mode"].map(MODE), "submissions": c["submissions"],
                      "packages fulfilled > once": [f"{k} / {n}" for k, n in zip(c["k"], c["n"])],
                      "rate (%) [CP 95 % CI]": [_ci(x) for _, x in c.iterrows()], "exactly once": c["exactly_one"]})
    cr = pd.read_csv(pc)
    notes = "Crash recovery (full SAR): " + "; ".join(
        f"{x['mode']}: {x.get('recovered_exactly_once')} of {x.get('trials')} trials recovered exactly once"
        + (f", no partial batch visible in {x.get('no_partial_batch_visible')}" if "no_partial_batch_visible" in x and not pd.isna(x.get("no_partial_batch_visible")) else "")
        for _, x in cr.iterrows())
    emit("XT05", "Concurrent conflicting claims and duplicate uploads by reconciliation design", t, [p, pc], "Clopper-Pearson", notes)

    # XT06 compromised courier
    p = P / "compromised_courier_v6.csv"
    d = pd.read_csv(p)
    t = []
    for att, g in d.groupby("attack", sort=False):
        row = {"attack": att.replace("_", " "), "metric": g["metric"].iloc[0].replace("_", " ")}
        for s in SYS:
            q = g[g["system"] == s]
            row[s] = (_ci(q.iloc[0]) + (f" (≤{pct(q.iloc[0]['upper95_if_zero'], 2)})" if q.iloc[0]["k"] == 0 else "")) if len(q) else "—"
        t.append(row)
    emit("XT06", "Compromised courier: forged-handover acceptance and honest completion (%), CP 95 % CI", pd.DataFrame(t), [p],
         "Clopper-Pearson; (≤x) = one-sided 95 % upper bound when 0 events")

    # XT07 performance
    p1, p2, p3 = P / "sar_performance_v6.csv", P / "latency_end_to_end_v6.csv", P / "record_bytes_v6.csv"
    pf = pd.read_csv(p1)
    t = pd.DataFrame({"reconciliation": pf["sar_mode"].map(MODE), "commit": pf["commit"],
                      "events/s (median [min, max])": [f"{a:.0f} [{b:.0f}, {c_:.0f}]" for a, b, c_ in zip(pf["events_per_s"], pf["events_per_s_min"], pf["events_per_s_max"])],
                      "p50 / p95 / p99 latency (ms)": [f"{a:.2f} / {b:.2f} / {c_:.2f}" for a, b, c_ in zip(pf["latency_p50_ms"], pf["latency_p95_ms"], pf["latency_p99_ms"])],
                      "storage (bytes/event)": pf["storage_bytes_per_event"].round(0), "repetitions": pf["reps"]})
    lat, rec = pd.read_csv(p2), pd.read_csv(p3)
    notes = ("End-to-end per COMPLETED delivery (normal condition, median ms; authentication / total incl. handover and SAR): "
             + "; ".join(f"{NAME[x.system]}: {x.t_auth_ms:.1f} / {x.t_total_ms:.1f} (n = {x.n})" for x in lat.itertuples())
             + ". Upload record size (median bytes): " + "; ".join(f"{x.system}: {x.upload_bytes:.0f}" for x in rec.itertuples()) + ".")
    emit("XT07", "Reconciliation throughput, latency and storage (10^4-event mixed queue, synchronous=FULL)", t, [p1, p2, p3],
         "median over repetitions", notes)
    return made
