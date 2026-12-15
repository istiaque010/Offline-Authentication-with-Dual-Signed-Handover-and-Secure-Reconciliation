"""Experiment stage orchestration (pilot / main).

Pipeline per stage:
  1. manifests      - seeded operational-mix cases, family fixtures, F04 factorial, F07 set
  2. explore        - every system executes every mix case once (transport per plan) with
                      a measurement-only probe; used for calibration and sweeps
  3. calibrate      - FARE and B3 tuned on train/validation only (tau grid)
  4. confirm        - test split re-executed END TO END with the tuned configurations;
                      replay(explore) is checked against these actual decisions
  5. designed sets  - F04 (staleness factorial) and F07 (device assurance) actual runs
  6. families       - S01-S20 x 4 systems with REAL QR PNG transport (scenario matrix)
Raw artifacts go to results/raw/<stage>/, derived data to results/processed/<stage>/.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

from ..actors.runner import World
from ..config import ROOT, config_hash, deep_merge, file_hashes, load_config
from ..data.scenario_generator import FAMILIES, Generator, generate_f04, generate_families, generate_mix
from ..scenarios.registry import expected_property, verdict
from ..transport.offline_channel import QrSettings
from . import calibration as cal
from .replay import CODE, ProposedParams, Replayer, validate_replay

SYSTEMS = ["B1", "B2", "B3", "PROPOSED"]


def write_jsonl(path: Path, rows: list[dict]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True, default=str) + "\n")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


# ------------------------------------------------------------------ worker
def _fare_cfg(cfg: dict, prop: dict | None) -> dict:
    if not prop:
        return cfg["fare"]
    w = dict(zip(("freshness", "value", "device", "context", "stale_value"), prop["weights"]))
    over = {"weights": w, "thresholds": {"step_up": prop["step_up"], "defer": prop["defer"]}}
    if prop.get("assurance_floor", "none") != "none":
        over["policy"] = {"assurance_floor": prop["assurance_floor"]}
    return deep_merge(cfg["fare"], over)


def _run_chunk(args) -> tuple[list[dict], list[dict]]:
    cfg, system, cases, root, mode, probe, b3_age, prop, tag = args[:9]
    policy_age, label, keep = (args[9:] + (None, None, None))[:3]
    qr = QrSettings.from_cfg(cfg["qr"], mode)
    w = World(Path(root), system, cfg, qr, b3_max_age_s=b3_age, fare_override=_fare_cfg(cfg, prop), policy_max_age_s=policy_age)
    out = []
    for c in cases:
        r = w.run_case(c, probe=probe)
        r["run"] = tag
        if label:
            r["system"] = label
        out.append({k: r.get(k) for k in keep} if keep else r)
    qm = w.qr_measurements()
    for q in qm:
        q["run"], q["system"] = tag, system
    w.close()
    return out, qm


def run_parallel(cfg, system, cases, root: Path, mode, probe, tag, b3_age=None, prop=None, workers=None,
                 policy_age=None, label=None, keep=None):
    """``policy_age``: signed status-age limit of this run's policy (v0.2 calibrates it);
    ``label``: system name recorded in the rows (e.g. PROPOSED_v01); ``keep``: columns to retain."""
    workers = workers or max(1, min(os.cpu_count() or 2, 8))
    chunks = [cases[i::workers] for i in range(workers) if cases[i::workers]]
    jobs = [(cfg, system, ch, str(root / f"{tag}_{label or system}_{i}"), mode, probe, b3_age, prop, tag, policy_age, label,
             tuple(keep) if keep else None) for i, ch in enumerate(chunks)]
    rows, qms = [], []
    with ProcessPoolExecutor(max_workers=len(jobs)) as ex:
        for r, q in ex.map(_run_chunk, jobs):
            rows += r
            qms += q
    return rows, qms


# ------------------------------------------------------------------ stage
def truth_cols():
    return ["case_id", "family", "seed", "split", "truth_unauthorized", "truth_revoked_unknown_offline", "attack",
            "uv_compromised", "revocation", "revocation_reason", "value_krw", "value_band", "device_class", "outage_h",
            "snapshot_lag_s", "elapsed_s", "true_status_age_s", "online"]


def join_truth(rows: list[dict], manifest: list[dict]) -> pd.DataFrame:
    """Evaluator-only join of outcomes with ground truth (after all decisions are made)."""
    t = pd.DataFrame(manifest)[truth_cols()]
    df = pd.DataFrame(rows)
    return df.drop(columns=[c for c in ("family", "online") if c in df]).merge(t, on="case_id", how="left")


def run_stage(stage: str, cfg: dict | None = None, out_root: Path | None = None, log=print) -> dict:
    cfg = cfg or load_config()
    plan = cfg["experiment_plan"]
    st = plan["stages"][stage]
    out_root = out_root or ROOT / "results"
    raw, proc = out_root / "raw" / stage, out_root / "processed" / stage
    raw.mkdir(parents=True, exist_ok=True)
    proc.mkdir(parents=True, exist_ok=True)
    rt = ROOT / cfg["default"]["runtime_dir"] / stage
    t_start = time.time()
    prov = {"stage": stage, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seeds": st["seeds"]}

    # 1. manifests ------------------------------------------------------------
    per_seed = st["cases"] // len(st["seeds"])
    mix = [c for s in st["seeds"] for c in generate_mix(cfg, s, per_seed)]
    fam = generate_families(cfg, st["seeds"][0] + 7, st["qr_subsample_per_family"] or 1)
    f04 = generate_f04(cfg, st["seeds"][0] + 13) if stage != "debug" else []
    g = Generator(cfg, st["seeds"][0] + 17, prefix="D")
    f07 = []
    for cond in ("software", "uv_secure", "uv_compromised"):
        for _ in range(300 if stage != "debug" else 20):
            c = g.mix_case(100, 5, outage_h=1.0, family="F07")
            c.update(customer_id=f"CUS-{c['case_id']}", attack="compromise", revocation="none", revocation_at=None, revocation_reason=None,
                     device_class="software" if cond == "software" else "uv", uv_compromised=cond == "uv_compromised")
            c["assurance_condition"] = cond
            f07.append(g._finalize(c))
    mdir = ROOT / "data" / "manifests"
    hashes = {name: write_jsonl(mdir / f"{stage}_{name}.jsonl", rows)
              for name, rows in (("mix", mix), ("families", fam), ("f04", f04), ("f07", f07))}
    sp = pd.DataFrame(mix)[["case_id", "split"]]
    (ROOT / "data" / "splits").mkdir(parents=True, exist_ok=True)
    sp.to_csv(ROOT / "data" / "splits" / f"{stage}_splits.csv", index=False)
    prov["manifest_sha256"] = hashes
    log(f"[{stage}] manifests: mix={len(mix)} families={len(fam)} f04={len(f04)} f07={len(f07)}")

    # 2. explore --------------------------------------------------------------
    explore = {}
    for s in SYSTEMS:
        t0 = time.time()
        rows, _ = run_parallel(cfg, s, mix, rt, st["transport"], True, "explore")
        explore[s] = join_truth(rows, mix)
        log(f"[{stage}] explore {s}: {len(rows)} attempts in {time.time() - t0:.0f}s")
    all_explore = pd.concat(explore.values())
    all_explore.to_json(raw / "trials_explore.jsonl", orient="records", lines=True)

    # replay self-consistency on the executed default configuration
    rv = {}
    for s in SYSTEMS:
        df = explore[s]
        rp = Replayer(df, cfg)
        if s == "PROPOSED":
            f = cfg["fare"]
            dec = rp.proposed(ProposedParams(tuple(f["weights"][k] for k in ("freshness", "value", "device", "context")),
                                             f["thresholds"]["step_up"], f["thresholds"]["defer"],
                                             f["policy"]["max_status_age_s"], f["policy"]["require_step_up_min_value_krw"]))
        elif s == "B3":
            dec = rp.baseline(True, cfg["baselines"]["b3"]["default_max_age_s"])
        else:
            dec = rp.baseline(s == "B2", None)
        rv[s] = validate_replay(df, dec)
    log(f"[{stage}] replay validation (explore, default configs): {rv}")

    # 3. calibrate ------------------------------------------------------------
    trn = explore["PROPOSED"][explore["PROPOSED"]["split"] == "train"]
    val = explore["PROPOSED"][explore["PROPOSED"]["split"] == "validation"]
    val_b3 = explore["B3"][explore["B3"]["split"] == "validation"]
    calib = {"proposed": {}, "b3": {}, "b3f": {}}
    for tau in [plan["tau_primary"]] + plan["tau_secondary"]:
        calib["proposed"][str(tau)] = cal.calibrate_proposed(trn, val, cfg, tau)
        calib["b3"][str(tau)] = cal.calibrate_b3(val_b3, cfg, tau)
        calib["b3f"][str(tau)] = cal.calibrate_b3f(val, cfg, tau)
    (proc / "calibration.json").write_text(json.dumps(calib, indent=2))
    tp = str(plan["tau_primary"])
    prop, b3 = calib["proposed"][tp], calib["b3"][tp]
    log(f"[{stage}] calibration tau={tp}: PROPOSED={prop.get('weights')} {prop.get('step_up')}/{prop.get('defer')} "
        f"val UAR={prop.get('val_UAR')} LDSR={prop.get('val_LDSR')} | B3 max_age={b3.get('max_age_s')} "
        f"val UAR={b3.get('val_UAR')} LDSR={b3.get('val_LDSR')}")

    # 4. confirm on TEST ------------------------------------------------------
    test_cases = [c for c in mix if c["split"] == "test"]
    confirm, cons = {}, {}
    for s in SYSTEMS:
        rows, _ = run_parallel(cfg, s, test_cases, rt, st["transport"], False, "confirm",
                               b3_age=b3.get("max_age_s"), prop=prop if prop.get("feasible") else None)
        confirm[s] = join_truth(rows, mix)
        ex = explore[s][explore[s]["split"] == "test"].set_index("case_id").loc[confirm[s]["case_id"]].reset_index()
        rp = Replayer(ex, cfg)
        if s == "PROPOSED" and prop.get("feasible"):
            dec = rp.proposed(ProposedParams(tuple(prop["weights"]), prop["step_up"], prop["defer"], prop["max_age_s"],
                                             prop["step_up_floor_krw"]))
        elif s == "B3":
            dec = rp.baseline(True, b3.get("max_age_s"))
        else:
            dec = rp.baseline(s != "B1", None)
        cons[s] = validate_replay(confirm[s], dec)
    log(f"[{stage}] replay vs confirmatory actual decisions (test): {cons}")
    conf_df = pd.concat(confirm.values())
    conf_df.to_json(raw / "trials_confirm.jsonl", orient="records", lines=True)

    # 5. designed sets --------------------------------------------------------
    designed = []
    for name, cases in (("f04", f04), ("f07", f07)):
        if not cases:
            continue
        for s in SYSTEMS:
            rows, _ = run_parallel(cfg, s, cases, rt, st["transport"], False, name, b3_age=b3.get("max_age_s"),
                                   prop=prop if prop.get("feasible") else None)
            d = join_truth(rows, cases)
            if name == "f07":
                d = d.merge(pd.DataFrame(cases)[["case_id", "assurance_condition"]], on="case_id")
            designed.append(d)
    if designed:
        pd.concat(designed).to_json(raw / "trials_designed.jsonl", orient="records", lines=True)

    # 6. families with REAL QR PNG -------------------------------------------
    fam_rows, qms = [], []
    for s in SYSTEMS:
        rows, q = run_parallel(cfg, s, fam, rt, "png", False, "families", b3_age=b3.get("max_age_s"),
                               prop=prop if prop.get("feasible") else None, workers=4)
        fam_rows += rows
        qms += q
    fam_df = join_truth(fam_rows, fam)
    fam_df["verdict"], fam_df["verdict_detail"] = zip(*[verdict(f, s, r) for f, s, r in
                                                        zip(fam_df["family"], fam_df["system"], fam_df.to_dict("records"))])
    fam_df["expected_property"] = fam_df["family"].map(expected_property)
    fam_df.to_json(raw / "trials_families.jsonl", orient="records", lines=True)
    pd.DataFrame(qms).to_csv(raw / "qr_measurements_protocol.csv", index=False)
    log(f"[{stage}] families (QR png): {fam_df.groupby(['system', 'verdict']).size().to_dict()}")

    # 7. sensitivity to the attacker value-targeting assumption (alpha) ----------
    sens_rows = []
    if stage != "debug":
        from .metrics import wilson
        from .statistics import mcnemar_exact, paired_bootstrap_diff
        n_s = max(2000, st["cases"] // 2)
        for alpha in plan["sensitivity"]["attacker_value_targeting_alpha"]:
            sm = [c for s_ in st["seeds"] for c in generate_mix(cfg, s_ + 500, n_s // len(st["seeds"]), alpha=alpha)]
            dfs = {}
            for s in ("B3", "PROPOSED"):
                rows, _ = run_parallel(cfg, s, sm, rt, st["transport"], True, f"sens{alpha}")
                dfs[s] = join_truth(rows, sm)
            tr_ = lambda s, sp: dfs[s][dfs[s]["split"] == sp]
            tau = plan["tau_primary"]
            cp = cal.calibrate_proposed(tr_("PROPOSED", "train"), tr_("PROPOSED", "validation"), cfg, tau)
            cb = cal.calibrate_b3(tr_("B3", "validation"), cfg, tau)
            if not (cp.get("feasible") and cb.get("feasible")):
                sens_rows.append({"alpha": alpha, "feasible": False})
                continue
            tp_, tb_ = tr_("PROPOSED", "test").sort_values("case_id"), tr_("B3", "test").sort_values("case_id")
            ap = Replayer(tp_.reset_index(drop=True), cfg).proposed(ProposedParams(tuple(cp["weights"]), cp["step_up"], cp["defer"],
                                                                                   cp["max_age_s"], cp["step_up_floor_krw"])) == 0
            ab = Replayer(tb_.reset_index(drop=True), cfg).baseline(True, cb["max_age_s"]) == 0
            o = ~tp_["online"].to_numpy(bool)
            u = tp_["truth_unauthorized"].to_numpy(bool)
            lg = o & ~u
            d, lo, hi = paired_bootstrap_diff(ap[lg], ab[lg], tp_["seed"].to_numpy()[lg], plan["bootstrap_resamples"], seed=5)
            sens_rows.append({"alpha": alpha, "feasible": True, "n_cases": len(sm), "weights": cp["weights"],
                              "step_up": cp["step_up"], "defer": cp["defer"], "b3_max_age_s": cb["max_age_s"],
                              "test_UAR_PROPOSED": ap[u & o].mean(), "test_UAR_B3": ab[u & o].mean(),
                              "test_LDSR_PROPOSED": ap[lg].mean(), "test_LDSR_B3": ab[lg].mean(),
                              "LDSR_diff_pp": 100 * d, "ci95_low_pp": 100 * lo, "ci95_high_pp": 100 * hi,
                              "mcnemar_p": mcnemar_exact(ap[lg], ab[lg])[2]})
            log(f"[{stage}] sensitivity alpha={alpha}: {sens_rows[-1]}")
        pd.DataFrame(sens_rows).to_csv(proc / "sensitivity_alpha.csv", index=False)

    # combined artifacts required by the contract --------------------------------
    trials = pd.concat([all_explore.assign(run="explore"), conf_df, fam_df] + designed, ignore_index=True)
    trials.to_json(raw / "trials.jsonl", orient="records", lines=True)
    tcols = ["case_id", "system", "run", "transport", "t_oac_ms", "t_auth_ms", "t_handover_ms", "t_sar_ms", "t_total_ms"]
    trials[tcols].to_csv(raw / "timings.csv", index=False)
    recon = trials[trials["sar_decisions"] != "NOT_UPLOADED"][["case_id", "system", "run", "family", "sar_decisions",
                                                                "sar_reasons", "sar_final", "fulfillments", "sar_latency_ms"]]
    recon.to_csv(raw / "reconciliation_protocol.csv", index=False)
    prov.update(replay_validation_explore=rv, replay_validation_confirm=cons, calibration=calib,
                config_hash=config_hash(cfg), runtime_s=time.time() - t_start,
                config_files=file_hashes(sorted((ROOT / "config").glob("*.yaml"))))
    (proc / "stage_provenance.json").write_text(json.dumps(prov, indent=2, default=str))
    log(f"[{stage}] done in {time.time() - t_start:.0f}s")
    return prov
