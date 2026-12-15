"""F01-F14 and QF01-QF03 from measured artifacts only. Each figure is saved as 300 dpi
PNG + vector PDF together with the exact CSV that was plotted."""
from __future__ import annotations

import json
import shutil
from pathlib import Path

import numpy as np
import pandas as pd

from ..config import ROOT, load_config
from .manifest import FIGURES
from .style import COLORS, LABELS, MARKERS, plt, save, setup

SYS = ["B1", "B2", "B3", "PROPOSED"]


def _err(g):
    return [100 * (g["rate"] - g["ci_low"]), 100 * (g["ci_high"] - g["rate"])]


def _line_by_system(df, x, metric, xlabel, ylabel, title, logx=False):
    fig, ax = plt.subplots(figsize=(5.2, 3.4))
    d = df[df["metric"] == metric]
    levels = sorted(d[x].unique())
    pos = {v: i for i, v in enumerate(levels)}
    for k, s in enumerate(SYS):
        g = d[d["system"] == s].sort_values(x)
        if g.empty:
            continue
        xs = g[x].map(pos) + (k - 1.5) * 0.06 if logx else g[x]  # categorical levels, slight dodge
        ax.errorbar(xs, 100 * g["rate"], yerr=_err(g), color=COLORS[s], marker=MARKERS[s], ms=4, capsize=2,
                    lw=1.3, label=LABELS[s])
    if logx:
        ax.set_xticks(range(len(levels)), [("online" if v == 0 else f"{v:g}") for v in levels])
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.legend(frameon=False)
    return fig, d


def make_figures(stage: str, cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    setup(cfg)
    P = ROOT / "results" / "processed" / stage
    R = ROOT / "results" / "raw" / stage
    out = ROOT / "results" / "figures" / stage
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    made = []

    def emit(fid, fig, data: pd.DataFrame, sources: list[Path]):
        base = out / fid
        paths = save(fig, base)
        data.to_csv(f"{base}_data.csv", index=False)
        made.append({"artifact_id": fid, "outputs": paths + [f"{base}_data.csv"], "sources": [str(s.relative_to(ROOT)) for s in sources]})
        log(f"  {fid} -> {Path(paths[0]).name}")

    f12 = P / "f01_f02_by_outage.csv"
    d = pd.read_csv(f12)
    fig, dd = _line_by_system(d, "outage_h", "UAR", "Outage duration (h)", "Unauthorized acceptance rate (%)",
                              "F01 Unauthorized acceptance across outage durations", logx=True)
    emit("F01", fig, dd, [f12])
    fig, dd = _line_by_system(d, "outage_h", "LDSR", "Outage duration (h)", "Legitimate delivery success (%)",
                              "F02 Legitimate delivery availability across outage durations", logx=True)
    emit("F02", fig, dd, [f12])

    # F03 frontier
    fp = P / "f03_frontier.csv"
    fr = pd.read_csv(fp)
    tau = cfg["experiment_plan"]["tau_primary"]
    fig, ax = plt.subplots(figsize=(5.2, 3.8))
    for s in SYS + ["B3F"]:
        g = fr[fr["system"] == s]
        if g.empty:
            continue
        if s == "PROPOSED":
            ax.scatter(100 * g["UAR"], 100 * g["LDSR"], s=6, color=COLORS[s], alpha=0.25, lw=0, label="Proposed threshold sweep")
            pts = g.sort_values(["UAR", "LDSR"], ascending=[True, False])
            env = pts[pts["LDSR"] >= pts["LDSR"].cummax()]
            ax.plot(100 * env["UAR"], 100 * env["LDSR"], color=COLORS[s], lw=1.6, label=LABELS[s] + " frontier")
        elif s == "B3":
            g = g.sort_values("UAR")
            ax.plot(100 * g["UAR"], 100 * g["LDSR"], color=COLORS[s], marker=".", ms=3, lw=1.2, label=LABELS[s] + " (age sweep)")
        elif s == "B3F":
            pts = g.sort_values(["UAR", "LDSR"], ascending=[True, False])
            env = pts[pts["LDSR"] >= pts["LDSR"].cummax()]
            ax.plot(100 * env["UAR"], 100 * env["LDSR"], color=COLORS[s], ls="--", lw=1.4,
                    label="B3F fixed age + fixed step-up rule (frontier)")
        else:
            ax.scatter(100 * g["UAR"], 100 * g["LDSR"], color=COLORS[s], marker=MARKERS[s], s=40, label=LABELS[s], zorder=3)
        sel = g[g["selected"] == True]  # noqa: E712
        if s in ("B3", "B3F", "PROPOSED") and len(sel):
            ax.scatter(100 * sel["UAR"], 100 * sel["LDSR"], s=90, facecolors="none", edgecolors="black", lw=1.4, zorder=4)
    ax.axvline(100 * tau, color="black", ls=":", lw=1)
    ax.text(100 * tau, 2, f" τ={tau:.0%}", fontsize=8)
    ax.set_xlabel("Unauthorized acceptance rate (%)  [held-out test]")
    ax.set_ylabel("Legitimate delivery success (%)")
    ax.set_title("F03 Security–availability Pareto analysis\n(circles: validation-selected operating points)")
    ax.legend(frameon=False, fontsize=7, loc="lower right")
    emit("F03", fig, fr, [fp])

    p4 = P / "f04_staleness.csv"
    if p4.exists() and p4.stat().st_size > 10:
        d4 = pd.read_csv(p4)
        fig, dd = _line_by_system(d4, "status_age_min", "revocation_exposure", "Signed snapshot age at decision (min)",
                                  "Revocation exposure (%)", "F04 Authorization exposure under status staleness\n(outage 2 h, elapsed 30 min fixed)")
        emit("F04", fig, d4, [p4])

    p5 = P / "f05_deferral_limits.csv"
    d5 = pd.read_csv(p5)
    fig, ax = plt.subplots(figsize=(5.2, 3.4))
    for s in ("B3", "PROPOSED"):
        g = d5[(d5["system"] == s) & (d5["population"] == "legit_offline")].sort_values("max_age_min")
        ax.errorbar(g["max_age_min"], 100 * g["rate"], yerr=_err(g), color=COLORS[s], marker=MARKERS[s], ms=4, capsize=2,
                    label=LABELS[s] + (" (fixed limit)" if s == "B3" else " (hard limit, calibrated FARE)"))
    ax.set_xscale("log")
    ax.set_xlabel("Maximum allowed snapshot age (min)")
    ax.set_ylabel("Deferral of legitimate attempts (%)")
    ax.set_title("F05 Deferral behaviour across freshness limits")
    ax.legend(frameon=False)
    emit("F05", fig, d5, [p5])

    p6 = P / "f06_fare_by_value.csv"
    d6 = pd.read_csv(p6).set_index("value_band")
    cols = [c for c in ("STANDARD_AUTH", "STEP_UP", "DEFER") if c in d6]
    sh = d6[cols].div(d6[cols].sum(axis=1), axis=0) * 100
    fig, ax = plt.subplots(figsize=(4.6, 3.4))
    bottom = np.zeros(len(sh))
    for c, col in zip(cols, ["#2ca02c", "#ffbf00", "#d62728"]):
        ax.bar(sh.index, sh[c], bottom=bottom, color=col, label=c.replace("_AUTH", "").title())
        bottom += sh[c].to_numpy()
    for i, (b, n) in enumerate(zip(sh.index, d6[cols].sum(axis=1))):
        ax.text(i, 101, f"n={int(n)}", ha="center", fontsize=8)
    ax.set_ylim(0, 108)
    ax.set_xlabel("Package value band")
    ax.set_ylabel("Share of FARE decisions (%)")
    ax.set_title("F06 FARE decisions by package value")
    ax.legend(frameon=False, ncol=3, fontsize=7, loc="lower center")
    emit("F06", fig, d6.reset_index(), [p6])

    p7 = P / "f07_assurance.csv"
    if p7.exists() and p7.stat().st_size > 10:
        d7 = pd.read_csv(p7)
        conds = ["software", "uv_secure", "uv_compromised"]
        fig, ax = plt.subplots(figsize=(5.2, 3.4))
        width = 0.2
        for i, s in enumerate(SYS):
            g = d7[d7["system"] == s].set_index("assurance_condition").reindex(conds)
            x = np.arange(len(conds)) + (i - 1.5) * width
            ax.bar(x, 100 * g["rate"], width, color=COLORS[s], label=LABELS[s],
                   yerr=[100 * (g["rate"] - g["ci_low"]), 100 * (g["ci_high"] - g["rate"])], capsize=2)
        ax.set_xticks(range(len(conds)), ["Software key only", "UV key, not stolen", "UV key also stolen"])
        ax.set_xlabel("Device-assurance condition (attacker holds Alice's software key)")
        ax.set_ylabel("Unauthorized acceptance (%)")
        ax.set_title("F07 Device-assurance sensitivity under key compromise")
        ax.legend(frameon=False, fontsize=7)
        emit("F07", fig, d7, [p7])

    p8 = P / "f08_weights.csv"
    d8 = pd.read_csv(p8)
    piv = d8.pivot(index="w_value", columns="w_freshness", values="objective_val_LDSR_at_tau") * 100
    fig, ax = plt.subplots(figsize=(5.0, 4.0))
    im = ax.imshow(piv.to_numpy(), origin="lower", cmap="viridis", aspect="auto")
    ax.set_xticks(range(len(piv.columns)), [f"{c:.1f}" for c in piv.columns])
    ax.set_yticks(range(len(piv.index)), [f"{c:.1f}" for c in piv.index])
    for (i, j), v in np.ndenumerate(piv.to_numpy()):
        if not np.isnan(v):
            ax.text(j, i, f"{v:.0f}", ha="center", va="center", fontsize=6, color="white" if v < np.nanmean(piv) else "black")
    ax.set_xlabel("Freshness weight $w_f$")
    ax.set_ylabel("Value weight $w_v$")
    fig.colorbar(im, ax=ax, label=f"Validation LDSR (%) s.t. UAR ≤ {tau:.0%}")
    ax.set_title("F08 FARE weight sensitivity\n($w_d=w_c=(1-w_f-w_v)/2$; blank = infeasible)")
    emit("F08", fig, d8, [p8])

    p9 = R / "bench_f09_components.csv"
    d9 = pd.read_csv(p9)
    ops = d9.drop_duplicates(["component", "operation"])[["component", "operation"]]
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    data = [d9[(d9["component"] == c) & (d9["operation"] == o)]["latency_ms"] for c, o in ops.itertuples(index=False)]
    bp = ax.boxplot(data, vert=False, showfliers=False, patch_artist=True)
    cmap = {"OAC": "#9467bd", "FARE": "#2ca02c", "AOAP": "#1f77b4", "DSHR": "#d62728"}
    for patch, c in zip(bp["boxes"], ops["component"]):
        patch.set_facecolor(cmap[c])
        patch.set_alpha(0.6)
    ax.set_yticks(range(1, len(ops) + 1), [f"{c}: {o}" for c, o in ops.itertuples(index=False)], fontsize=7)
    ax.set_xscale("log")
    ax.set_xlabel("Processing latency (ms, log scale; outliers hidden)")
    ax.set_title("F09 Component-level cryptographic latency (single process)")
    emit("F09", fig, d9, [p9])

    p10 = R / "bench_f10_concurrency.csv"
    d10 = pd.read_csv(p10)
    agg = d10.groupby("concurrent_sessions")["t_auth_ms"].quantile([0.5, 0.95, 0.99]).unstack().reset_index()
    agg.columns = ["concurrent_sessions", "p50_ms", "p95_ms", "p99_ms"]
    agg["n"] = d10.groupby("concurrent_sessions").size().to_numpy()
    fig, ax = plt.subplots(figsize=(5.0, 3.4))
    ax.plot(agg["concurrent_sessions"], agg["p95_ms"], marker="o", color="black", label="p95")
    ax.plot(agg["concurrent_sessions"], agg["p50_ms"], marker=".", ls="--", color="grey", label="p50")
    ax.set_xscale("log", base=2)
    ax.set_xlabel("Concurrent sessions (worker processes)")
    ax.set_ylabel("End-to-end auth software latency (ms)")
    ax.set_title("F10 Authentication tail latency under concurrent workloads\n(PROPOSED, bypass transport, Phase II A–C)")
    ax.legend(frameon=False)
    emit("F10", fig, agg, [p10])

    p11 = R / "qr_measurements_protocol.csv"
    d11 = pd.read_csv(p11)
    enc = d11[d11["direction"] == "encode"].drop_duplicates(subset=None)
    order = ["TOKEN", "OAC", "CHALLENGE", "RESPONSE", "AUTH_RESULT", "HANDOVER_ACK", "RECEIPT_ACK"]
    order = [o for o in order if o in set(enc["message_type"])]
    first = enc[enc["frame_index"] == 0]
    fig, ax = plt.subplots(figsize=(6.0, 3.4))
    ax.boxplot([first[first["message_type"] == o]["envelope_bytes"] for o in order], showfliers=True)
    for i, o in enumerate(order, 1):
        g = first[first["message_type"] == o]
        ax.text(i, g["envelope_bytes"].max() * 1.04, f"frames≤{int(g['frames'].max())}\nv{int(g['qr_version'].median())}",
                ha="center", fontsize=6)
    ax.set_xticks(range(1, len(order) + 1), order, rotation=20, fontsize=8)
    ax.set_ylabel("QR envelope payload (bytes)")
    ax.set_title("F11 QR message size distribution (real PNG transport; annotations: frames, median QR version)")
    emit("F11", fig, first, [p11])

    p12 = R / "bench_f12_sar_throughput.csv"
    d12 = pd.read_csv(p12)
    fig, ax = plt.subplots(figsize=(5.0, 3.4))
    ax.plot(d12["queued_events"], d12["events_per_s"], marker="o", color="black")
    ax.set_xscale("log")
    ax.set_xlabel("Queued handover events reconciled")
    ax.set_ylabel("SAR throughput (events/s)")
    ax.set_title("F12 Reconciliation throughput scaling (single server, SQLite FULL)")
    emit("F12", fig, d12, [p12])

    p13 = R / "bench_f13_sar_categories.csv"
    d13 = pd.read_csv(p13)
    cats = ["valid", "duplicate", "invalid_tampered", "conflict", "revoked_during_outage"]
    fig, ax = plt.subplots(figsize=(5.6, 3.4))
    ax.boxplot([d13[d13["category"] == c]["latency_ms"] for c in cats], showfliers=False)
    ax.set_xticks(range(1, len(cats) + 1), ["valid", "duplicate", "invalid\n(tampered)", "conflict", "revoked\nduring outage"], fontsize=8)
    ax.set_ylabel("SAR processing latency (ms)")
    ax.set_title("F13 Reconciliation latency by event category")
    emit("F13", fig, d13, [p13])

    p14 = R / "bench_f14_storage.csv"
    d14 = pd.read_csv(p14)
    fig, ax = plt.subplots(figsize=(5.0, 3.4))
    ax.plot(d14["pending_handovers"], d14["bob_db_mb"], marker="o", color="black", label="bob.db on disk")
    ax.plot(d14["pending_handovers"], d14["payload_mb"], marker=".", ls="--", color="grey", label="queued bundle bytes")
    ax.set_xlabel("Pending (un-reconciled) handovers on courier device")
    ax.set_ylabel("Storage (MB)")
    ax.set_title("F14 Offline queue storage growth")
    ax.legend(frameon=False)
    emit("F14", fig, d14, [p14])

    # ---------------- QR supplements
    q1 = R / "bench_qf01_payload.csv"
    dq = pd.read_csv(q1)
    dq = dq[dq["fits"] == True]  # noqa: E712
    agg = dq.groupby(["encoding", "payload_bytes"]).agg(encode_ms=("encode_ms", "median"), decode_ms=("decode_ms", "median"),
                                                         success=("success", "mean"), version=("qr_version", "median")).reset_index()
    fig, ax = plt.subplots(figsize=(5.2, 3.4))
    for e, ls in (("base45", "-"), ("base64url", "--")):
        g = agg[agg["encoding"] == e]
        ax.plot(g["payload_bytes"], g["encode_ms"], ls=ls, marker="o", ms=3, color="#1f77b4", label=f"encode ({e})")
        ax.plot(g["payload_bytes"], g["decode_ms"], ls=ls, marker="s", ms=3, color="#d62728", label=f"decode ({e})")
    ax.set_xlabel("Envelope payload (bytes)")
    ax.set_ylabel("Median latency (ms)")
    ax.set_title("QF01 QR encode/decode latency vs payload (software PNG)")
    ax.legend(frameon=False, fontsize=7)
    emit("QF01", fig, agg, [q1])

    q2 = R / "bench_qf02_degradation.csv"
    d2 = pd.read_csv(q2)
    agg2 = d2.groupby(["kind", "level", "decoder"])["success"].mean().reset_index()
    kinds = ["blur", "noise", "rotation", "scale", "jpeg"]
    xl = {"blur": "Gaussian σ (px)", "noise": "noise std (grey levels)", "rotation": "rotation (deg)",
          "scale": "downscale factor", "jpeg": "JPEG quality"}
    fig, axes = plt.subplots(1, 5, figsize=(11, 2.6), sharey=True)
    for ax, k in zip(axes, kinds):
        for dec, ls in (("aruco", "-"), ("classic", "--")):
            g = agg2[(agg2["kind"] == k) & (agg2["decoder"] == dec)].sort_values("level")
            ax.plot(g["level"], 100 * g["success"], ls=ls, marker="o", ms=3, color="black" if dec == "aruco" else "grey", label=dec)
        ax.set_xlabel(xl[k])
        if k in ("scale", "jpeg"):
            ax.invert_xaxis()
    axes[0].set_ylabel("Decode success (%)")
    axes[0].legend(frameon=False, fontsize=7)
    fig.suptitle("QF02 QR decode success under seeded image degradation (ECC M, 400-byte payload; software images, not camera)", fontsize=9)
    emit("QF02", fig, agg2, [q2])

    q3 = R / "bench_qf03_ecc.csv"
    d3 = pd.read_csv(q3)
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(8.4, 3.2))
    cap = d3.groupby("ecc")["capacity_bytes"].first().reindex(["L", "M", "Q", "H"])
    a1.bar(cap.index, cap.to_numpy(), color="#555555")
    a1.set_xlabel("ECC level")
    a1.set_ylabel("Single-QR capacity (envelope bytes, Base45)")
    fit = d3[d3["fits"] == True]  # noqa: E712
    for ecc, m in zip(["L", "M", "Q", "H"], ["o", "s", "^", "D"]):
        g = fit[fit["ecc"] == ecc].groupby("payload_bytes")["noisy_success"].mean()
        a2.plot(g.index, 100 * g.to_numpy(), marker=m, label=f"ECC {ecc}")
    a2.set_xlabel("Envelope payload (bytes)")
    a2.set_ylabel("Decode success with noise std 60 (%)")
    a2.legend(frameon=False, fontsize=7)
    fig.suptitle("QF03 QR ECC level vs capacity and robustness (software images)", fontsize=9)
    emit("QF03", fig, d3, [q3])

    (out / "figures_index.json").write_text(json.dumps(made, indent=2))
    return made
