"""Figure/table manifest, automated non-overlap audit and publication-export verification."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pandas as pd

from ..config import ROOT, config_hash, file_hashes, load_config

FIGURES = {
    "F01": ("RQ1", "outage duration (h)", "UAR (%)", "Wilson 95% CI per outage level", "confirm test trials", "security degradation vs outage length"),
    "F02": ("RQ2", "outage duration (h)", "LDSR (%)", "Wilson 95% CI per outage level", "confirm test trials", "availability degradation vs outage length"),
    "F03": ("RQ2", "policy threshold sweep (B3 age; FARE step-up/defer)", "UAR vs LDSR", "held-out test replay; selected points from validation", "explore test trials + calibration", "matched-UAR frontier comparison"),
    "F04": ("RQ1", "signed snapshot age (min), outage & elapsed fixed", "revocation exposure (%)", "Wilson 95% CI", "designed F04 factorial", "isolated stale-status effect"),
    "F05": ("RQ2", "maximum allowed snapshot age (min)", "deferral of legitimate attempts (%)", "Wilson 95% CI; test replay", "explore test trials", "cost of mandatory strictness"),
    "F06": ("RQ3", "package value band", "share of standard/step-up/defer", "counts -> shares", "confirm PROPOSED test trials", "risk-dependent decision allocation"),
    "F07": ("RQ3", "device-assurance condition", "UAR under key compromise (%)", "Wilson 95% CI", "designed F07 set", "independent assurance impact"),
    "F08": ("RQ3", "w_f x w_v", "validation LDSR s.t. UAR<=tau", "per-cell calibration on train, scored on validation", "explore train/validation trials", "robustness to weights"),
    "F09": ("RQ4", "protocol component/operation", "latency (ms)", "distribution over repetitions", "component microbenchmark", "computational bottlenecks"),
    "F10": ("RQ4", "concurrent sessions", "p50/p95 auth latency (ms)", "quantiles", "concurrency benchmark", "PC workload scaling"),
    "F11": ("RQ4", "message type", "QR envelope bytes", "distribution; frames annotated", "real-PNG protocol QR measurements", "QR transport feasibility"),
    "F12": ("RQ5", "queued events", "SAR events/s", "single run per size", "SAR throughput benchmark", "SAR scalability"),
    "F13": ("RQ5", "event category", "SAR latency (ms)", "distribution", "SAR category benchmark", "cost of adjudication"),
    "F14": ("RQ5", "pending handovers", "courier storage (MB)", "checkpoints", "queue storage benchmark", "local storage scaling"),
    "QF01": ("RQ4", "payload bytes x text encoding", "encode/decode ms", "median", "QR payload sweep", "QR processing cost vs size"),
    "QF02": ("RQ4", "degradation type/level x decoder", "decode success (%)", "mean over seeded trials", "QR degradation benchmark", "software-image robustness"),
    "QF03": ("RQ4", "ECC level", "capacity; noisy decode success", "binary search; mean", "QR ECC benchmark", "ECC capacity/robustness trade-off"),
}
TABLES = {
    "T01": ("General", "platform & configuration", "reproducibility metadata"),
    "T02": ("General", "workload & threat model", "inputs and assumptions"),
    "T03": ("General", "baseline capabilities", "architectural comparison"),
    "T04": ("RQ3", "FARE policy configuration", "policy specification incl. calibrated values"),
    "T05": ("RQ1", "attack-specific outcomes", "categorical counts per attack, not outage trends"),
    "T06": ("RQ1", "protocol correctness properties", "invariant verification"),
    "T07": ("RQ4", "protocol operation counts", "complexity, not latency"),
    "T08": ("RQ3", "FARE ablation", "component contribution"),
    "T09": ("RQ5", "SAR reconciliation correctness", "state correctness, not throughput"),
    "T10": ("RQ2", "statistical hypothesis tests", "inference"),
    "ST01": ("RQ2", "attacker value-targeting alpha", "robustness of the primary comparison to a key assumption"),
    "QT01": ("RQ4", "QR envelope schema & parameters", "transport specification"),
    "QT02": ("RQ4", "QR message inventory & frame counts", "message classes, not size distributions"),
}
# ---- v0.2 (stage v2) artifacts --------------------------------------------------------------
FIGURES.update({
    "V01": ("RQ2", "revocation-exposure budget eps x UAR budget tau", "test LDSR; achieved test exposure", "Wilson 95% CI; operating points selected on validation", "test replay of explore evidence (primary cell = executed)", "security-availability trade-off under two security constraints"),
    "V02": ("RQ3", "signed status-age limit x FARE defer threshold", "test UAR, exposure, LDSR", "point estimates per grid cell", "test replay, selected PROPOSED weights", "how freshness limit and risk threshold trade security for availability"),
    "V03": ("RQ1", "signed snapshot age (min)", "revocation exposure (%)", "Wilson 95% CI", "designed F04 factorial (executed)", "stale-revocation exposure: v0.1 vs v0.2 vs baselines"),
    "V04": ("RQ3", "P(second factor usable | key stolen)", "UAR under key compromise (%)", "Wilson 95% CI", "designed CORR set (executed)", "correlated key + second-factor compromise"),
    "V05": ("RQ2", "threat-model condition", "LDSR and UAR difference PROPOSED - B3F (pp)", "paired bootstrap 95% CI", "sensitivity sets (executed, frozen policies)", "robustness of FARE's contribution to assumptions"),
    "V06": ("RQ1/RQ2", "outage duration (h)", "UAR and LDSR (%)", "Wilson 95% CI", "confirmatory test execution", "security and availability vs outage length"),
    "V07": ("RQ5", "queued events", "SAR events/s", "single run per size and mode", "SAR throughput benchmark (v0.2) + v0.1 measurements", "SAR scalability after indexing and group commit"),
    "V08": ("RQ5", "group-commit batch size", "SAR events/s", "single run per batch size", "SAR batch sweep", "cost of per-event durability"),
})
TABLES.update({
    "VT01": ("RQ3", "calibrated operating points", "policy specification incl. validation bounds"),
    "VT02": ("RQ1/RQ2", "systems incl. v0.1 point", "original vs improved security and availability (executed)"),
    "VT03": ("RQ2", "hypothesis tests", "inference with Holm correction"),
    "VT04": ("RQ3", "FARE v0.2 ablation", "contribution of each change"),
    "VT05": ("RQ2", "sensitivity conditions x systems", "absolute rates (complements V05 differences)"),
    "VT06": ("RQ5", "SAR correctness checks at scale", "state correctness, not throughput curves"),
    "VT07": ("RQ1", "scenario families x systems", "real-QR property verdicts"),
    "VT08": ("General", "assumptions register", "synthetic inputs vs measured outputs"),
})
# ---- v0.3 (stage v3) artifacts --------------------------------------------------------------
FIGURES.update({
    "W01": ("RQ2/RQ3", "key-compromise budget kappa; tau x eps at primary kappa", "test LDSR vs KC acceptance", "Wilson 95% CI; operating points selected on validation", "test replay of explore evidence", "what the key-compromise constraint costs in availability, vs B3F"),
    "W02": ("RQ3", "recipient device class", "key-compromise acceptance (%)", "Wilson 95% CI", "confirmatory KC test execution", "where residual key-compromise risk lies (software-only devices)"),
    "W03": ("RQ3", "P(second factor usable | key stolen)", "UAR under key compromise (%)", "Wilson 95% CI (pooled over bypass levels)", "designed CORR set (executed)", "correlated compromise: v0.3 vs v0.2 vs B3F"),
    "W04": ("RQ1/RQ2", "outage duration (h)", "LDSR, UAR, KC acceptance (%)", "Wilson 95% CI", "confirmatory test execution", "security and availability vs outage length"),
    "W05": ("RQ2", "hypothesis / threat-model condition", "paired differences v0.3 - comparator (pp)", "paired bootstrap 95% CI", "confirmatory execution + sensitivity sets (frozen policies)", "inference and robustness"),
    "W06": ("RQ3", "pre-specified variant", "test LDSR vs KC acceptance", "Wilson 95% CI", "test replay, each variant calibrated", "mandatory vs conditional floor vs score-only; f*v usefulness"),
})
TABLES.update({
    "WT01": ("RQ3", "calibrated operating points (v0.3)", "policy specification incl. validation bounds"),
    "WT02": ("RQ1/RQ2/RQ3", "systems incl. frozen v0.2", "v0.2 vs v0.3 vs baselines (executed), incl. device breakdown"),
    "WT03": ("RQ2", "hypothesis tests (v0.3)", "inference with Holm correction"),
    "WT04": ("RQ3", "v0.3 variants", "contribution of floor type, f*v, kappa constraint"),
    "WT05": ("RQ2", "sensitivity conditions x systems (v0.3)", "absolute rates (complements W05 differences)"),
    "WT06": ("RQ1", "scenario families x systems (v0.3)", "real-QR property verdicts"),
    "WT07": ("General", "assumptions register (v0.3)", "synthetic inputs vs measured outputs"),
})
# ---- v0.4 (stage v4) artifacts --------------------------------------------------------------
FIGURES.update({
    "Y01": ("RQ3", "system x recipient device class", "fresh KC acceptance vs fresh LDSR", "Wilson 95% CI", "executed decisions on fresh v4 sets (frozen policies)", "mandatory vs conditional floor vs B3F, and where each one's residual risk lies"),
    "Y02": ("RQ1/RQ3", "outage duration (h)", "LDSR, KC acceptance, revocation exposure (%)", "Wilson 95% CI", "fresh per-outage sets (executed)", "short-outage stolen-key risk; 8 h reversal; exposure cost of v0.4's longer limit"),
    "Y03": ("RQ2/RQ3", "hypothesis / outage level", "paired differences vs comparator (pp)", "paired bootstrap 95% CI; NI margin", "fresh sets (executed)", "confirmatory inference at a glance"),
})
TABLES.update({
    "YT01": ("RQ3", "frozen policies (v0.4)", "policy specification; no tuning in v0.4"),
    "YT02": ("RQ2/RQ3", "systems x metrics, v0.3 test vs v0.4 fresh", "replication of v0.3 rates on fresh cases"),
    "YT03": ("RQ2/RQ3", "hypothesis tests (v0.4)", "pre-registered inference with Holm; claim rule outcome"),
    "YT04": ("RQ3", "kappa budget (v0.4 fresh KC)", "point and one-sided upper bound vs kappa"),
    "YT05": ("RQ1", "status-age band at 8 h outage", "mechanism of the 8 h reversal"),
    "YT06": ("RQ2", "B3F status-age limit (exploratory)", "is v0.4's gain the score or the longer limit? matched-exposure comparison"),
})
# ---- v6 (scenario evaluation) artifacts ------------------------------------------------------
FIGURES.update({
    "X01": ("RQ1/RQ3", "outage duration x revocation hazard", "LDSR, UAR, revoked acceptance, post-SAR fulfilment, KC (%)", "Wilson 95% CI", "executed end-to-end, fresh seeds, frozen policies", "behaviour under extended outages and delayed revocation"),
    "X02": ("RQ3/RQ4", "attack class x system", "attack success (%)", "per-cell rate (CIs in source CSV)", "single-attack sets + compromised-courier instances", "where each design stops or admits each attack"),
    "X03": ("RQ5", "upload delay x reconciliation design", "correct adjudication, undetected, false dispute (%)", "Clopper-Pearson 95% CI", "reconciliation of generated uploads", "why revocation is adjudicated by signed handover time"),
    "X04": ("RQ5", "reconciliation design", "double fulfilment (%), throughput (ev/s)", "counts; median and min-max over repetitions", "4-process races, duplicate uploads, 10^4-event queues", "exactly-once and its cost"),
    "X05": ("RQ2/RQ3", "condition x metric", "FARE - B3F (pp)", "paired bootstrap 95% CI; fixed better/similar/worse rule", "executed end-to-end", "where FARE is better, similar or worse than the strongest baseline"),
})
TABLES.update({
    "XT01": ("General", "systems and reconciliation designs", "definitions"),
    "XT02": ("RQ1/RQ3", "key condition x metric x system", "rates with CIs"),
    "XT03": ("RQ2-RQ5", "comparisons by part and comparator", "better / similar / worse counts"),
    "XT04": ("RQ5", "delayed sync tests", "SAR vs simpler reconciliation, Holm"),
    "XT05": ("RQ5", "conflicts, duplicates, crash", "exactly-once by design"),
    "XT06": ("RQ4", "compromised courier", "forged-handover acceptance per system"),
    "XT07": ("RQ5", "performance", "throughput, latency, storage, record size"),
})
# explicit, reviewed overlap relations (same underlying data, different analytical purpose)
OVERLAP = {
    "F01": "T05 uses the same confirm trials but tabulates per-attack categories (no outage axis)",
    "F02": "none", "F03": "T10 reports inference at the selected points only, not the sweep",
    "F06": "T04 lists configuration, not decision shares", "F08": "T08 ablates features; F08 varies weights",
    "F09": "T07 counts operations; F09 measures latency", "F11": "QT02 lists frame counts/fields, not size distributions",
    "F12": "T09 reports correctness; F12 throughput", "F13": "T09 reports final states; F13 latency",
    "V01": "VT02 reports executed primary-cell rates of all systems; V01 the replayed tau x eps sweep of 3 methods",
    "V03": "VT02 reports pooled REV-test exposure; V03 the designed staleness factorial", "V04": "none",
    "V05": "VT05 reports absolute rates per system; V05 paired differences with CIs",
    "V06": "VT02 pools outage levels; V06 resolves them", "V07": "VT06 reports correctness; V07 throughput",
    "V08": "VT06 reports correctness; V08 batch-size throughput",
    "W01": "WT02 reports executed primary-cell rates; W01 replayed kappa and tau x eps sweeps", "W02": "WT02 reports pooled KC acceptance only; the per-device breakdown appears only in W02",
    "W03": "none", "W04": "WT02 pools outage levels; W04 resolves them",
    "W05": "WT03 lists the confirmatory tests numerically; W05 adds the sensitivity differences", "W06": "WT04 lists variant configurations and paired differences; W06 absolute rates",
    "Y01": "YT02 reports pooled fresh rates; the per-device breakdown appears only in Y01", "Y02": "YT05 attributes the 8 h LDSR difference; Y02 shows rates per outage level",
    "Y03": "YT03 lists the confirmatory tests numerically; Y03 adds the outage differences",
    "X01": "XT02 lists selected cells as formatted strings; X01 plots every outage level", "X02": "XT06 lists courier attacks with CIs; X02 adds authorization attacks as a heat map",
    "X03": "XT04 reports paired tests; X03 rates with CIs per delay", "X04": "XT05 lists counts; XT07 throughput numbers; X04 visual comparison",
    "X05": "XT03 counts classifications over all comparators; X05 shows FARE - B3F effects with CIs",
}


def sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_manifest(stage: str, figs: list[dict], tables: list[dict], cfg: dict) -> Path:
    entries = []
    for f in figs:
        rq, iv, dv, agg, src, insight = FIGURES[f["artifact_id"]]
        entries.append({"artifact_id": f["artifact_id"], "kind": "figure", "research_question": rq, "independent_variables": iv,
                        "dependent_variables": dv, "aggregation": agg, "source_description": src,
                        "source_files": {s: sha(ROOT / s) for s in f["sources"]}, "statistical_method": agg,
                        "unique_insight": insight, "overlap_with": OVERLAP.get(f["artifact_id"], "none"),
                        "output_paths": [str(Path(p).relative_to(ROOT)) for p in f["outputs"]]})
    for t in tables:
        rq, what, insight = TABLES[t["artifact_id"]]
        entries.append({"artifact_id": t["artifact_id"], "kind": "table", "research_question": rq, "independent_variables": what,
                        "dependent_variables": t.get("columns"), "aggregation": "see table notes",
                        "source_files": {s: sha(ROOT / s) for s in t["sources"]}, "statistical_method": t.get("method", "counts"),
                        "unique_insight": insight, "overlap_with": "none",
                        "output_paths": [str(Path(p).relative_to(ROOT)) for p in t["outputs"]]})
    doc = {"stage": stage, "config_hash": config_hash(cfg), "artifacts": entries}
    p = ROOT / "results" / "provenance" / f"figure_table_manifest_{stage}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=2))
    lines = [f"# Figure / table manifest (stage `{stage}`, config {doc['config_hash'][:12]})", "",
             f"Machine-readable version: `{p.relative_to(ROOT).as_posix()}` (includes SHA-256 of every source file).", "",
             "| ID | RQ | Independent | Dependent | Aggregation / method | Unique insight | Overlap | Outputs |", "|---|---|---|---|---|---|---|---|"]
    for e in entries:
        outs = ", ".join(Path(o).name for o in e["output_paths"])
        dv = e["dependent_variables"] if isinstance(e["dependent_variables"], str) else "see table"
        lines.append(f"| {e['artifact_id']} | {e['research_question']} | {e['independent_variables']} | {dv} | "
                     f"{e['statistical_method']} | {e['unique_insight']} | {e['overlap_with']} | {outs} |")
    doc_name = "FIGURE_TABLE_MANIFEST.md" if stage == "main" else f"FIGURE_TABLE_MANIFEST_{stage}.md"
    (ROOT / "docs" / doc_name).write_text("\n".join(lines), encoding="utf-8")
    return p


def overlap_audit(stage: str, figs: list[dict], tables: list[dict]) -> tuple[Path, list[str]]:
    """Reject identical metric-by-condition matrices appearing both as a figure and a table."""
    problems, lines = [], [f"# Figure/table overlap audit ({stage})", ""]
    fig_data = {f["artifact_id"]: pd.read_csv([o for o in f["outputs"] if o.endswith("_data.csv")][0]) for f in figs}
    tab_data = {t["artifact_id"]: pd.read_csv([o for o in t["outputs"] if o.endswith(".csv")][0]) for t in tables}
    lines.append("| Figure | Table | shared columns | identical numeric matrix | verdict |")
    lines.append("|---|---|---|---|---|")
    for fi, fd in fig_data.items():
        for ti, td in tab_data.items():
            shared = sorted(set(fd.columns) & set(td.columns))
            num = [c for c in shared if pd.api.types.is_numeric_dtype(fd[c]) and pd.api.types.is_numeric_dtype(td[c])]
            identical = False
            if len(num) >= 2 and len(fd) == len(td):
                try:
                    identical = bool((fd[num].round(9).reset_index(drop=True) == td[num].round(9).reset_index(drop=True)).all().all())
                except Exception:
                    identical = False
            if len(shared) >= 3 or identical:
                verdict = "REJECT" if identical else "ok (different aggregation)"
                if identical:
                    problems.append(f"{fi} and {ti} contain the same numeric matrix")
                lines.append(f"| {fi} | {ti} | {', '.join(shared[:6])} | {identical} | {verdict} |")
    lines += ["", "Pairs not listed share fewer than 3 columns and no identical numeric matrix.", "",
              "## Declared relations", ""] + [f"- **{k}**: {v}" for k, v in OVERLAP.items()]
    lines += ["", f"**Result:** {'FAIL' if problems else 'PASS'} ({len(problems)} problems)"] + [f"- {p}" for p in problems]
    p = ROOT / "results" / "reports" / f"figure_table_overlap_audit_{stage}.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines), encoding="utf-8")
    return p, problems


def verify(stage: str) -> list[str]:
    """Publication-export gate (instructions section 14)."""
    errs = []
    mp = ROOT / "results" / "provenance" / f"figure_table_manifest_{stage}.json"
    if not mp.exists():
        return [f"missing manifest {mp}"]
    doc = json.loads(mp.read_text(encoding="utf-8"))
    if not doc.get("config_hash"):
        errs.append("manifest lacks configuration hash")
    for a in doc["artifacts"]:
        if not a["source_files"]:
            errs.append(f"{a['artifact_id']}: no source dataset")
        for s, h in a["source_files"].items():
            if not (ROOT / s).exists():
                errs.append(f"{a['artifact_id']}: source missing {s}")
            elif sha(ROOT / s) != h:
                errs.append(f"{a['artifact_id']}: source changed since export {s}")
        for o in a["output_paths"]:
            if not (ROOT / o).exists():
                errs.append(f"{a['artifact_id']}: output missing {o}")
            elif o.endswith((".csv", ".md", ".tex")):
                txt = (ROOT / o).read_text(encoding="utf-8", errors="ignore").lower()
                if "placeholder" in txt or "mock" in txt or "hypothetical" in txt:
                    errs.append(f"{a['artifact_id']}: placeholder/mock content in {o}")
    q = ROOT / "results" / "raw" / stage / "qr_measurements_protocol.csv"
    if q.exists():
        d = pd.read_csv(q)
        if "png_bytes" not in d or d[d["direction"] == "encode"]["png_bytes"].isna().any():
            errs.append("QR measurement without PNG encoding")
    ci_cols = {fid: {"ci_low", "ci_high"} for fid in ("F01", "F02", "F04", "F05", "F07", "V03", "V04", "V06")}
    ci_cols.update({fid: {"ci_low", "ci_high"} for fid in ("W02", "W03", "W04")})
    ci_cols.update(W01={"LDSR_ci_low", "LDSR_ci_high", "KC_ci_low", "KC_ci_high"}, W05={"ci_low_pp", "ci_high_pp"},
                   W06={"LDSR_ci_low", "LDSR_ci_high", "KC_ci_low", "KC_ci_high"})
    ci_cols.update(X01={"ci_low", "ci_high"}, X02={"ci_low", "ci_high"}, X03={"ci_low", "ci_high"}, X05={"ci95_low_pp", "ci95_high_pp"})
    ci_cols.update(Y01={"LDSR_ci_low", "LDSR_ci_high", "KC_ci_low", "KC_ci_high"}, Y02={"ci_low", "ci_high"}, Y03={"ci_low_pp", "ci_high_pp"})
    ci_cols.update(V01={"LDSR_ci_low", "LDSR_ci_high", "EXP_ci_low", "EXP_ci_high"},
                   V05={"LDSR_ci_low_pp", "LDSR_ci_high_pp", "UAR_ci_low_pp", "UAR_ci_high_pp"})
    for fid, need in ci_cols.items():
        p = ROOT / "results" / "figures" / stage / f"{fid}_data.csv"
        if p.exists() and not need <= set(pd.read_csv(p).columns):
            errs.append(f"{fid}: confidence intervals missing")
    return errs
