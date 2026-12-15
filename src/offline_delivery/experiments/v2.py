"""Stage ``v2`` (v0.2): FARE security recalibration, correlated compromise and sensitivity.

Pipeline (protocol EXECUTION everywhere except where "replay" is stated):
  1. manifests   operational MIX (same seeds as v0.1 ``main`` -> identical cases, hash-checked),
                 revocation-enriched set REV (designed hazard), F04 staleness factorial (same
                 seed as v0.1), CORR correlated-compromise set, SENS sensitivity conditions,
                 S01-S20 fixtures
  2. explore     B1, B2, B3, PROPOSED execute MIX and REV once with the measurement probe
  3. calibrate   train/validation only: PROPOSED v0.2, B3F, B3 for every (tau, eps) cell;
                 ablations at the primary cell (calibration_v2)
  4. confirm     MIX and REV test splits re-executed end to end by B1, B2, B3, B3F, PROPOSED and
                 PROPOSED_v01 (frozen v0.1 operating point); replay(explore) must equal them
  5. designed    F04 and CORR, six systems
  6. sensitivity frozen primary-cell policies, six systems, every SENS condition
  7. families    S01-S20 with REAL QR PNG, five systems
Raw artifacts: results/raw/v2/; derived: results/processed/v2/ (``analysis_v2``).
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import pandas as pd

from ..config import ROOT, config_hash, deep_merge, file_hashes
from ..data.scenario_generator import Generator, generate_f04, generate_families, generate_mix
from ..scenarios.registry import expected_property, verdict
from . import calibration_v2 as cv2
from .calibration import b3f_params
from .replay import Replayer, validate_replay
from .runner import join_truth, run_parallel, truth_cols, write_jsonl

EXPLORE_SYSTEMS = ["B1", "B2", "B3", "PROPOSED"]
LABELS = ["B1", "B2", "B3", "B3F", "PROPOSED", "PROPOSED_v01"]
SLIM = ["case_id", "system", "decision", "reason", "fare_level", "handover_state", "sar_final", "fulfillments",
        "status_age_s", "risk", "run"]


def cell(tau, eps) -> str:
    return f"{tau}|{eps}"


def specs(cfg: dict, calib: dict) -> dict[str, dict]:
    """Executable configuration of every compared system at the PRIMARY (tau, eps) cell."""
    v2 = cfg["experiment_plan"]["v2"]
    c = cell(v2["tau_primary"], v2["eps_primary"])
    p, f, b, v01 = calib["proposed"][c], calib["b3f"][c], calib["b3"][c], calib["v01"]
    out = {"B1": {"system": "B1"}, "B2": {"system": "B2"}}
    if b["feasible"]:
        out["B3"] = {"system": "B3", "b3_age": b["max_age_s"]}
    if f["feasible"]:
        fp = b3f_params(cfg, f["max_age_s"], f["rule"])
        out["B3F"] = {"system": "B3F", "prop": {"weights": list(fp.weights), "step_up": fp.step_up, "defer": fp.defer},
                      "policy_age": fp.max_age_s, "params": fp}
    if p["feasible"]:
        out["PROPOSED"] = {"system": "PROPOSED", "prop": p, "policy_age": p["max_age_s"], "params": cv2.params_of(p)}
    out["PROPOSED_v01"] = {"system": "PROPOSED", "prop": v01, "policy_age": v01["max_age_s"], "label": "PROPOSED_v01",
                           "params": cv2.params_of(v01)}
    return out


def replay_decisions(label: str, spec: dict, rows: dict[str, pd.DataFrame], cfg: dict):
    """Decisions of a system spec re-derived from the explore evidence of the executing system."""
    if label in ("B1", "B2"):
        return Replayer(rows[label], cfg).baseline(label == "B2", None)
    if label == "B3":
        return Replayer(rows["B3"], cfg).baseline(True, spec["b3_age"])
    return Replayer(rows["PROPOSED"], cfg).proposed(spec["params"])


def execute(cfg, label, spec, cases, rt, mode, tag, probe=False, keep=None, workers=None):
    rows, qm = run_parallel(cfg, spec["system"], cases, rt, mode, probe, tag, b3_age=spec.get("b3_age"),
                            prop=spec.get("prop"), policy_age=spec.get("policy_age"), label=spec.get("label"),
                            keep=keep, workers=workers)
    return rows, qm


def _sha(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def build_sets_v2(cfg: dict, stage: str = "v2") -> tuple:
    """Deterministically regenerate the v2 case sets (mix, rev, f04, corr, sens, families) from their seeds."""
    plan = cfg["experiment_plan"]
    v2 = plan["v2"]
    st = plan["stages"][stage]
    per_seed = st["cases"] // len(st["seeds"])
    mix = [c for s in st["seeds"] for c in generate_mix(cfg, s, per_seed)]
    rs = v2["revocation_set"]
    cfg_rev = deep_merge(cfg, {"scenarios": {"revocation": {"hazard_per_hour": rs["revocation_hazard_per_hour"]}}})
    rev = [dict(c, family="REV") for s in rs["seeds"] for c in generate_mix(cfg_rev, s, rs["cases"] // len(rs["seeds"]))]
    f04 = generate_f04(deep_merge(cfg, {"experiment_plan": {"factorial_f04": v2["f04"]}}), st["seeds"][0] + 13)
    cc = v2["correlated_compromise"]
    corr = []
    for share in cc["device_theft_share"]:
        for bypass in cc["unlock_bypass_given_theft"]:
            model = {"mode": "correlated", "device_theft_share": share, "unlock_bypass_given_theft": bypass,
                     "uv_given_remote_exfiltration": cc["uv_given_remote_exfiltration"]}
            g = Generator(deep_merge(cfg, {"scenarios": {"compromise_model": model}}),
                          4001 + int(100 * share) * 10 + int(10 * bypass), prefix="K")
            for _ in range(cc["cases_per_condition"]):
                c = g.mix_case(100, 5, outage_h=1.0, family="CORR")
                c.update(customer_id=f"CUS-{c['case_id']}", attack="compromise", revocation="none", revocation_at=None,
                         revocation_reason=None, device_class="uv")
                c["uv_compromised"] = g._uv_stolen(c)
                c.update(theft_share=share, unlock_bypass=bypass,
                         p_uv_given_key=share * bypass + (1 - share) * cc["uv_given_remote_exfiltration"])
                corr.append(g._finalize(c))
    sens = {}
    sv = v2["sensitivity"]
    for k, (name, ov) in enumerate(sv["conditions"].items()):
        cs = generate_mix(deep_merge(cfg, {"scenarios": ov}), sv["seed_base"] + 10 * k, sv["cases_per_condition"])
        sens[name] = [dict(c, condition=name) for c in cs]
    fam = generate_families(cfg, st["seeds"][0] + 7, st["qr_subsample_per_family"] or 1)
    return mix, rev, f04, corr, sens, fam


def manifest_rows(sets: tuple) -> dict:
    mix, rev, f04, corr, sens, fam = sets
    return {"mix": mix, "rev": rev, "f04": f04, "corr": corr, "families": fam,
            "sensitivity": [c for v in sens.values() for c in v]}


def run_stage_v2(cfg: dict, log=print, stage: str = "v2") -> dict:
    plan = cfg["experiment_plan"]
    v2 = plan["v2"]
    st = plan["stages"][stage]
    raw, proc = ROOT / "results" / "raw" / stage, ROOT / "results" / "processed" / stage
    raw.mkdir(parents=True, exist_ok=True)
    proc.mkdir(parents=True, exist_ok=True)
    rt = ROOT / cfg["default"]["runtime_dir"] / stage
    t_start = time.time()
    prov = {"stage": stage, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seeds": st["seeds"]}

    # 1. manifests ---------------------------------------------------------------------------
    sets = build_sets_v2(cfg, stage)
    mix, rev, f04, corr, sens, fam = sets
    mdir = ROOT / "data" / "manifests"
    hashes = {name: write_jsonl(mdir / f"{stage}_{name}.jsonl", rows) for name, rows in manifest_rows(sets).items()}
    same = {k: hashes[k] == _sha(mdir / f"main_{k}.jsonl") for k in ("mix", "f04", "families")}
    prov.update(manifest_sha256=hashes, identical_to_v01_main=same)
    pd.DataFrame(mix)[["case_id", "split"]].to_csv(ROOT / "data" / "splits" / f"{stage}_splits.csv", index=False)
    log(f"[{stage}] manifests: mix={len(mix)} rev={len(rev)} f04={len(f04)} corr={len(corr)} "
        f"sens={sum(map(len, sens.values()))} ({len(sens)} conditions) families={len(fam)}; "
        f"identical to v0.1 main: {same}")

    # 2. explore -----------------------------------------------------------------------------
    explore = {"mix": {}, "rev": {}}
    for set_, cases in (("mix", mix), ("rev", rev)):
        for s in EXPLORE_SYSTEMS:
            t0 = time.time()
            rows, _ = run_parallel(cfg, s, cases, rt, st["transport"], True, f"explore_{set_}")
            explore[set_][s] = join_truth(rows, cases).assign(set=set_)
            log(f"[{stage}] explore {set_} {s}: {len(rows)} attempts in {time.time() - t0:.0f}s")
    pd.concat([d for v in explore.values() for d in v.values()]).to_json(raw / "trials_explore.jsonl", orient="records", lines=True)

    # 3. calibrate ---------------------------------------------------------------------------
    sp = lambda set_, s, split: explore[set_][s][explore[set_][s]["split"] == split]
    cells = [(t, e) for t in v2["tau_grid"] for e in v2["eps_grid"]]
    t0 = time.time()
    v01 = json.loads((ROOT / v2["v01_calibration"]).read_text(encoding="utf-8"))["proposed"][str(plan["tau_primary"])]
    calib = {"cells": [cell(*c) for c in cells], "primary": cell(v2["tau_primary"], v2["eps_primary"]),
             "proposed": cv2.calibrate_proposed_v2(sp("mix", "PROPOSED", "train"), sp("mix", "PROPOSED", "validation"),
                                                   sp("rev", "PROPOSED", "train"), sp("rev", "PROPOSED", "validation"), cfg, cells),
             "b3f": cv2.calibrate_b3f_v2(sp("mix", "PROPOSED", "validation"), sp("rev", "PROPOSED", "validation"), cfg, cells),
             "b3": cv2.calibrate_b3_v2(sp("mix", "B3", "validation"), sp("rev", "B3", "validation"), cfg, cells),
             "v01": dict(v01, step_up_floor_krw=v01.get("step_up_floor_krw", 500000))}
    prim = [(v2["tau_primary"], v2["eps_primary"])]
    args = (sp("mix", "PROPOSED", "train"), sp("mix", "PROPOSED", "validation"), sp("rev", "PROPOSED", "train"),
            sp("rev", "PROPOSED", "validation"), cfg)
    grid4 = [w + (0.0,) for w in cv2.simplex(v2["weight_grid_step"], 4)]
    calib["ablations"] = {
        "v0.2 full": calib["proposed"][calib["primary"]],
        "no staleness x value term": cv2.calibrate_proposed_v2(*args, prim, weight_grid=grid4)[calib["primary"]],
        "fixed 8 h status-age limit": cv2.calibrate_proposed_v2(*args, prim, ages=[cfg["fare"]["policy"]["max_status_age_s"]])[calib["primary"]],
        "freshness feature only": cv2.calibrate_proposed_v2(*args, prim, weight_grid=[(1.0, 0, 0, 0, 0)])[calib["primary"]],
        "no step-up (defer instead)": cv2.calibrate_proposed_v2(*args, prim, step_up_enabled=False)[calib["primary"]],
        "no exposure constraint (eps = 1)": calib["proposed"][cell(v2["tau_primary"], 1.0)],
        "v0.1 operating point (frozen)": calib["v01"],
    }
    (proc / "calibration.json").write_text(json.dumps(calib, indent=2))
    P = calib["proposed"][calib["primary"]]
    log(f"[{stage}] calibration ({time.time() - t0:.0f}s) primary {calib['primary']}: PROPOSED w={P.get('weights')} "
        f"age={P.get('max_age_s')} {P.get('step_up')}/{P.get('defer')} val UAR={P.get('val_UAR')} EXP={P.get('val_EXP')} "
        f"LDSR={P.get('val_LDSR')} | B3F {calib['b3f'][calib['primary']]} | B3 {calib['b3'][calib['primary']]}")

    # 4. confirm (test) ------------------------------------------------------------------------
    S = specs(cfg, calib)
    test = {"mix": [c for c in mix if c["split"] == "test"], "rev": [c for c in rev if c["split"] == "test"]}
    confirm, cons = [], {}
    for label, spec in S.items():
        for set_, cases in test.items():
            rows, _ = execute(cfg, label, spec, cases, rt, st["transport"], f"confirm_{set_}")
            d = join_truth(rows, cases).assign(set=set_)
            ex = {s: explore[set_][s].set_index("case_id").loc[d["case_id"]].reset_index() for s in EXPLORE_SYSTEMS}
            cons[f"{label}/{set_}"] = validate_replay(d, replay_decisions(label, spec, ex, cfg))
            confirm.append(d)
    log(f"[{stage}] replay vs confirmatory execution: {cons}")
    conf_df = pd.concat(confirm)
    conf_df.to_json(raw / "trials_confirm.jsonl", orient="records", lines=True)

    # 5. designed sets --------------------------------------------------------------------------
    designed = []
    extra = {"CORR": ["case_id", "theft_share", "unlock_bypass", "p_uv_given_key"]}
    for name, cases in (("F04", f04), ("CORR", corr)):
        for label, spec in S.items():
            rows, _ = execute(cfg, label, spec, cases, rt, st["transport"], name.lower())
            d = join_truth(rows, cases)
            if name in extra:
                d = d.merge(pd.DataFrame(cases)[extra[name]], on="case_id")
            designed.append(d)
        log(f"[{stage}] designed {name}: {len(cases)} cases x {len(S)} systems")
    des_df = pd.concat(designed)
    des_df.to_json(raw / "trials_designed.jsonl", orient="records", lines=True)

    # 6. sensitivity (frozen primary-cell policies) -------------------------------------------
    sens_rows = []
    t0 = time.time()
    for name, cases in sens.items():
        for label, spec in S.items():
            rows, _ = execute(cfg, label, spec, cases, rt, st["transport"], "sens", keep=SLIM)
            sens_rows.append(join_truth(rows, cases).assign(condition=name))
        log(f"[{stage}] sensitivity {name}: {len(cases)} cases x {len(S)} systems ({time.time() - t0:.0f}s)")
    sens_df = pd.concat(sens_rows)
    sens_df.to_json(raw / "trials_sensitivity.jsonl", orient="records", lines=True)

    # 7. families with REAL QR PNG -------------------------------------------------------------
    fam_rows, qms = [], []
    for label in ("B1", "B2", "B3", "B3F", "PROPOSED"):
        if label in S:
            rows, q = execute(cfg, label, S[label], fam, rt, "png", "families", workers=4)
            fam_rows += rows
            qms += q
    fam_df = join_truth(fam_rows, fam)
    fam_df["verdict"], fam_df["verdict_detail"] = zip(*[verdict(f, s, r) for f, s, r in
                                                        zip(fam_df["family"], fam_df["system"], fam_df.to_dict("records"))])
    fam_df["expected_property"] = fam_df["family"].map(expected_property)
    fam_df.to_json(raw / "trials_families.jsonl", orient="records", lines=True)
    pd.DataFrame(qms).to_csv(raw / "qr_measurements_protocol.csv", index=False)
    log(f"[{stage}] families (QR png): {fam_df.groupby(['system', 'verdict']).size().to_dict()}")

    # combined artifacts ------------------------------------------------------------------------
    trials = pd.concat([conf_df, fam_df, des_df], ignore_index=True)
    trials.to_json(raw / "trials.jsonl", orient="records", lines=True)
    tcols = ["case_id", "system", "run", "transport", "t_oac_ms", "t_auth_ms", "t_handover_ms", "t_sar_ms", "t_total_ms"]
    trials[tcols].to_csv(raw / "timings.csv", index=False)
    recon = trials[trials["sar_decisions"] != "NOT_UPLOADED"][["case_id", "system", "run", "family", "sar_decisions",
                                                                "sar_reasons", "sar_final", "fulfillments", "sar_latency_ms"]]
    recon.to_csv(raw / "reconciliation_protocol.csv", index=False)
    prov.update(replay_validation_confirm=cons, calibration_primary=calib["primary"], config_hash=config_hash(cfg),
                runtime_s=time.time() - t_start, config_files=file_hashes(sorted((ROOT / "config").glob("*.yaml"))),
                truth_columns=truth_cols())
    (proc / "stage_provenance.json").write_text(json.dumps(prov, indent=2, default=str))
    log(f"[{stage}] done in {time.time() - t_start:.0f}s")
    return prov
