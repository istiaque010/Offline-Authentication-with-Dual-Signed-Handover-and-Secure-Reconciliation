"""Command-line interface (instructions section 13).

  python -m offline_delivery.cli init
  python -m offline_delivery.cli generate-data --orders 100 --seed 42
  python -m offline_delivery.cli generate-scenarios --families all --runs-per-family 10 --seed 42
  python -m offline_delivery.cli demo --scenario S02 --qr-mode png --show-artifacts [--hosting subprocess]
  python -m offline_delivery.cli test-scenarios --all --qr-mode png [--runs 3]
  python -m offline_delivery.cli experiment --stage pilot|main [--skip-bench]
  python -m offline_delivery.cli report --stage pilot|main
  python -m offline_delivery.cli verify-results --stage pilot|main
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import sys
import time
from dataclasses import asdict
from pathlib import Path

import pandas as pd

from .config import ROOT, config_hash, file_hashes, load_config


def _say(tag: str, msg: str) -> None:
    print(f"[{tag}] {msg}", flush=True)


def cmd_init(a, cfg):
    for d in ("runtime", "results/raw", "results/processed", "results/figures", "results/tables", "results/provenance",
              "results/reports", "data/synthetic", "data/manifests", "data/splits"):
        (ROOT / d).mkdir(parents=True, exist_ok=True)
    _say("INIT", f"config valid (hash {config_hash(cfg)[:12]}); directories ready under {ROOT}")


def cmd_generate_data(a, cfg):
    """Synthetic order workload (descriptive; actors are provisioned at run time)."""
    from .data.scenario_generator import Generator
    g = Generator(cfg, a.seed, prefix="W")
    rows = [g.mix_case(max(5, a.orders * 4 // 10), max(2, a.orders // 50)) for _ in range(a.orders)]
    df = pd.DataFrame(rows)[["order_id", "package_id", "customer_id", "courier_id", "value_krw", "value_band", "device_class", "t_order"]]
    out = ROOT / "data" / "synthetic" / f"orders_seed{a.seed}_{a.orders}.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)
    assert df["order_id"].is_unique and df["package_id"].is_unique
    _say("DATA", f"{len(df)} synthetic orders -> {out.relative_to(ROOT)} ({df['customer_id'].nunique()} customers, "
                 f"{df['courier_id'].nunique()} couriers; referential integrity checked)")


def cmd_generate_scenarios(a, cfg):
    from .data.scenario_generator import FAMILIES, generate_families
    from .experiments.runner import write_jsonl
    fams = list(FAMILIES) if a.families == "all" else a.families.split(",")
    rows = generate_families(cfg, a.seed, a.runs_per_family, fams)
    p = ROOT / "data" / "manifests" / f"families_seed{a.seed}_r{a.runs_per_family}.jsonl"
    h = write_jsonl(p, rows)
    _say("SCEN", f"{len(rows)} fixtures for {len(fams)} families -> {p.relative_to(ROOT)} sha256={h[:16]}")


def cmd_demo(a, cfg):
    from .actors.runner import World
    from .data.scenario_generator import generate_families
    from .transport.offline_channel import QrSettings
    c = generate_families(cfg, a.seed, 1, [a.scenario])[0]
    if a.scenario == "S02":
        c.update(order_id="ORD-1001", package_id="PKG-1001", value_krw=1_000_000, value_band="high", customer_id="ALICE",
                 courier_id="BOB", device_class="uv")
    qr = QrSettings.from_cfg(cfg["qr"], a.qr_mode)
    qr.keep_png = True
    root = ROOT / "runtime" / "demo"
    w = World(root, a.system, cfg, qr, hosting=a.hosting)
    _say("SERVER", f"prepaid order {c['order_id']} value KRW {c['value_krw']:,}; courier {c['courier_id']} assigned; OAC signed "
                   f"(policy {w.policy[0]['policy_id']} v{w.policy[0]['version']}); hosting={a.hosting}")
    _say("NETWORK", f"online -> offline at t={c['t_outage_start']}; Bob's last signed status at t={c['t_status']}")
    r = w.run_case(c)
    qm = sorted(w.qr_measurements(), key=lambda m: m["ts"])
    for m in qm:
        if m["direction"] == "encode":
            _say(m["actor"].upper(), f"{m['message_type']} QR PNG created: {m['envelope_bytes']} B envelope, "
                                     f"QR v{m['qr_version']} ECC {m['ecc']}, PNG {m['png_bytes']} B")
        else:
            _say(m["actor"].upper(), f"{m['message_type']} QR decoded from pixels in {m['decode_ms']:.1f} ms (ok={m['success']})")
    _say("FARE", f"level={r['fare_level']} risk={r['risk']} status_age={r['status_age_s']}s")
    _say("BOB", f"offline decision {r['decision']} ({r['reason']})")
    if r["handover_state"] != "NOT_ATTEMPTED":
        _say("SIMULATOR", "physical handover event triggered (SIMULATED)")
        _say("BOB", f"handover evidence: {r['handover_state']}")
    _say("NETWORK", "offline -> online")
    _say("SAR", f"{r['sar_decisions']} ({r['sar_reasons']}); authoritative fulfillment count for {c['package_id']} = {r['fulfillments']}")
    if a.show_artifacts:
        pngs = sorted(p for p in root.rglob("*.png"))
        _say("ARTIFACTS", f"{len(pngs)} QR PNG files under {root.relative_to(ROOT)} e.g. {[str(p.relative_to(ROOT)) for p in pngs[:3]]}")
        _say("ARTIFACTS", f"server DB {w.server.db_path.relative_to(ROOT)}; actor DBs under runtime/demo/alice, runtime/demo/bob")
    w.close()


def cmd_test_scenarios(a, cfg):
    from .actors.runner import World
    from .data.scenario_generator import FAMILIES, generate_families
    from .scenarios.registry import expected_property, verdict
    from .transport.offline_channel import QrSettings
    fams = list(FAMILIES) if a.all or not a.families else a.families.split(",")
    cases = generate_families(cfg, a.seed, a.runs, fams)
    rows = []
    for s in ("B1", "B2", "B3", "PROPOSED"):
        w = World(ROOT / "runtime" / "scenarios" / s, s, cfg, QrSettings.from_cfg(cfg["qr"], a.qr_mode), hosting=a.hosting)
        for c in cases:
            r = w.run_case(c)
            v, det = verdict(c["family"], s, r)
            rows.append({**r, "verdict": v, "verdict_detail": det, "expected_property": expected_property(c["family"])})
        w.close()
    df = pd.DataFrame(rows)
    out = ROOT / "results" / "reports" / "scenario_test_run.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out, index=False)
    piv = df.pivot_table(index="family", columns="system", values="verdict", aggfunc=lambda x: ",".join(sorted(set(x))))
    print(piv.to_string())
    nfail = int((df["verdict"] == "FAIL").sum())
    _say("SCEN", f"{len(df)} executions ({a.qr_mode}); FAIL={nfail}; details -> {out.relative_to(ROOT)}")
    if nfail:
        print(df[df["verdict"] == "FAIL"][["family", "system", "verdict_detail"]].to_string())
        sys.exit(1)


def capture_environment(cfg, stage: str) -> Path:
    from .experiments.analysis import environment_table
    import subprocess
    try:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip() or None
    except Exception:
        commit = None
    env = environment_table()
    doc = {"stage": stage, "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "git_commit": commit,
           "environment": dict(zip(env["item"], env["value"])), "config_hash": config_hash(cfg),
           "config_files": file_hashes(sorted((ROOT / "config").glob("*.yaml"))),
           "manifests": file_hashes(sorted((ROOT / "data" / "manifests").glob(f"{stage}_*.jsonl"))),
           "raw_artifacts": file_hashes(sorted((ROOT / "results" / "raw" / stage).glob("*")))}
    p = ROOT / "results" / "provenance" / f"manifest_{stage}.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, indent=2))
    return p


def cmd_experiment(a, cfg):
    from .experiments.analysis import analyse
    from .experiments.benchmarks import run_benchmarks
    from .experiments.runner import run_stage
    if a.stage == "v2":  # v0.2 pipeline (FARE security recalibration + SAR scaling)
        from .experiments.analysis_v2 import analyse_v2
        from .experiments.benchmarks import run_sar_benchmarks
        from .experiments.v2 import run_stage_v2
        if not a.skip_runs:
            run_stage_v2(cfg, log=lambda m: _say("EXP", m))
        if not a.skip_bench:
            run_sar_benchmarks("v2", cfg, log=lambda m: _say("BENCH", m))
        analyse_v2("v2", cfg, log=lambda m: _say("ANALYSIS", m))
        p = capture_environment(cfg, "v2")
        _say("EXP", f"provenance -> {p.relative_to(ROOT)}")
        return
    if a.stage == "v3":  # v0.3 pipeline (key-compromise constraint + signed assurance floor); no SAR change
        from .experiments.analysis_v3 import analyse_v3
        from .experiments.v3 import run_stage_v3
        if not a.skip_runs:
            run_stage_v3(cfg, log=lambda m: _say("EXP", m))
        analyse_v3("v3", cfg, log=lambda m: _say("ANALYSIS", m))
        p = capture_environment(cfg, "v3")
        _say("EXP", f"provenance -> {p.relative_to(ROOT)}")
        return
    if a.stage == "v4":  # v0.4 confirmatory mandatory-floor study: frozen policies, fresh cases, no calibration
        from .experiments.analysis_v4 import analyse_v4
        from .experiments.v4 import run_stage_v4
        if not a.skip_runs:
            run_stage_v4(cfg, log=lambda m: _say("EXP", m))
        analyse_v4("v4", cfg, log=lambda m: _say("ANALYSIS", m))
        from .experiments.exploratory_v4 import exploratory_v4   # D-44: added after the confirmatory analysis
        exploratory_v4("v4", cfg, log=lambda m: _say("EXPLORATORY", m))
        p = capture_environment(cfg, "v4")
        _say("EXP", f"provenance -> {p.relative_to(ROOT)}")
        return
    if a.stage == "v6":  # scenario-based evaluation (D-48): frozen policies, fresh seeds
        from .experiments.analysis_v6 import analyse_v6
        from .experiments.v6 import run_stage_v6
        if not a.skip_runs:
            run_stage_v6(cfg, log=lambda m: _say("EXP", m))
        analyse_v6("v6", cfg, log=lambda m: _say("ANALYSIS", m))
        p = capture_environment(cfg, "v6")
        _say("EXP", f"provenance -> {p.relative_to(ROOT)}")
        return
    run_stage(a.stage, cfg, log=lambda m: _say("EXP", m))
    if not a.skip_bench:
        run_benchmarks(a.stage, cfg, log=lambda m: _say("BENCH", m))
    analyse(a.stage, cfg, log=lambda m: _say("ANALYSIS", m))
    p = capture_environment(cfg, a.stage)
    _say("EXP", f"provenance -> {p.relative_to(ROOT)}")


def cmd_report(a, cfg):
    from .reporting.generate_figures import make_figures
    from .reporting.generate_tables import make_tables
    from .reporting.manifest import overlap_audit, write_manifest
    if a.stage == "v2":
        from .reporting.v2_report import make_figures_v2, make_tables_v2
        figs = make_figures_v2(a.stage, cfg, log=lambda m: _say("FIG", m))
        tabs = make_tables_v2(a.stage, cfg, log=lambda m: _say("TAB", m))
    elif a.stage == "v3":
        from .reporting.v3_report import make_figures_v3, make_tables_v3
        figs = make_figures_v3(a.stage, cfg, log=lambda m: _say("FIG", m))
        tabs = make_tables_v3(a.stage, cfg, log=lambda m: _say("TAB", m))
    elif a.stage == "v6":
        from .reporting.v6_report import make_figures_v6, make_tables_v6
        figs = make_figures_v6(a.stage, cfg, log=lambda m: _say("FIG", m))
        tabs = make_tables_v6(a.stage, cfg, log=lambda m: _say("TAB", m))
    elif a.stage == "v4":
        from .reporting.v4_report import make_figures_v4, make_tables_v4
        figs = make_figures_v4(a.stage, cfg, log=lambda m: _say("FIG", m))
        tabs = make_tables_v4(a.stage, cfg, log=lambda m: _say("TAB", m))
    else:
        figs = make_figures(a.stage, cfg, log=lambda m: _say("FIG", m))
        tabs = make_tables(a.stage, cfg, log=lambda m: _say("TAB", m))
    mp = write_manifest(a.stage, figs, tabs, cfg)
    ap, problems = overlap_audit(a.stage, figs, tabs)
    if a.stage not in ("v2", "v3", "v4", "v6"):
        write_invariant_report(a.stage)
    _say("REPORT", f"{len(figs)} figures, {len(tabs)} tables; manifest {mp.relative_to(ROOT)}; overlap audit "
                   f"{'PASS' if not problems else 'FAIL'} -> {ap.relative_to(ROOT)}")


def write_invariant_report(stage: str) -> Path:
    t6 = ROOT / "results" / "tables" / stage / "T06.csv"
    d = pd.read_csv(t6)
    lines = [f"# Invariant report ({stage})", "", "Zero observed failures are reported with a one-sided 95% upper bound "
             "(Clopper–Pearson), not as proof of impossibility.", "", "| ID | property | checks | failures | 95% upper bound | note |",
             "|---|---|---|---|---|---|"]
    from .experiments.metrics import clopper_upper
    for r in d.itertuples():
        ub = clopper_upper(int(r.failures), int(r.checks)) if r.checks else float("nan")
        lines.append(f"| {r.invariant} | {r.property} | {r.checks} | {r.failures} | {ub:.4%} | {r.note if isinstance(r.note, str) else ''} |")
    p = ROOT / "results" / "reports" / f"invariant_report_{stage}.md"
    p.write_text("\n".join(lines), encoding="utf-8")
    return p


def cmd_verify(a, cfg):
    from .reporting.manifest import verify
    errs = verify(a.stage)
    for e in errs:
        _say("VERIFY", "ERROR " + e)
    _say("VERIFY", "PASS: all artifacts trace to hashed sources; no placeholders; QR measurements from PNG; CIs present"
         if not errs else f"FAIL ({len(errs)} problems)")
    sys.exit(1 if errs else 0)


def cmd_regen_manifests(a, cfg):
    """Rebuild the v2-style case manifests from their seeds and check them against the recorded SHA-256."""
    import json
    from .experiments.runner import write_jsonl
    from .experiments.v2 import build_sets_v2, manifest_rows
    want = json.loads((ROOT / "results" / "processed" / a.stage / "stage_provenance.json").read_text(encoding="utf-8"))["manifest_sha256"]
    out = Path(a.out) if a.out else ROOT / "data" / "manifests"
    bad = 0
    for name, rows in manifest_rows(build_sets_v2(cfg, a.stage)).items():
        ok = write_jsonl(out / f"{a.stage}_{name}.jsonl", rows) == want[name]
        bad += not ok
        _say("MANIFEST", f"{a.stage}_{name}.jsonl ({len(rows)} cases) sha256 {'matches' if ok else 'DIFFERS from'} record")
    sys.exit(1 if bad else 0)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="offline_delivery")
    ap.add_argument("--config", default=None)
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("init")
    p = sp.add_parser("generate-data"); p.add_argument("--orders", type=int, default=100); p.add_argument("--seed", type=int, default=42)
    p = sp.add_parser("generate-scenarios"); p.add_argument("--families", default="all"); p.add_argument("--runs-per-family", type=int, default=10)
    p.add_argument("--seed", type=int, default=42)
    p = sp.add_parser("demo"); p.add_argument("--scenario", default="S02"); p.add_argument("--qr-mode", default="png")
    p.add_argument("--system", default="PROPOSED"); p.add_argument("--show-artifacts", action="store_true"); p.add_argument("--seed", type=int, default=1)
    p.add_argument("--hosting", default="inprocess", choices=["inprocess", "subprocess"])
    p = sp.add_parser("test-scenarios"); p.add_argument("--all", action="store_true"); p.add_argument("--families", default=None)
    p.add_argument("--qr-mode", default="png"); p.add_argument("--runs", type=int, default=3); p.add_argument("--seed", type=int, default=42)
    p.add_argument("--hosting", default="inprocess", choices=["inprocess", "subprocess"])
    p = sp.add_parser("experiment"); p.add_argument("--stage", default="pilot"); p.add_argument("--skip-bench", action="store_true")
    p.add_argument("--skip-runs", action="store_true", help="v2/v3: reuse existing raw trials (re-run benchmarks/analysis only)")
    p.add_argument("--config-plan", dest="plan", default=None)
    p = sp.add_parser("report"); p.add_argument("--stage", default="pilot"); p.add_argument("--figures", default="all"); p.add_argument("--tables", default="all")
    p = sp.add_parser("verify-results"); p.add_argument("--stage", default="pilot")
    p = sp.add_parser("regen-manifests"); p.add_argument("--stage", default="v2"); p.add_argument("--out", default=None)
    a = ap.parse_args(argv)
    cfg = load_config(a.config)
    {"init": cmd_init, "generate-data": cmd_generate_data, "generate-scenarios": cmd_generate_scenarios, "demo": cmd_demo,
     "test-scenarios": cmd_test_scenarios, "experiment": cmd_experiment, "report": cmd_report,
     "verify-results": cmd_verify, "regen-manifests": cmd_regen_manifests}[a.cmd](a, cfg)


if __name__ == "__main__":
    main()
