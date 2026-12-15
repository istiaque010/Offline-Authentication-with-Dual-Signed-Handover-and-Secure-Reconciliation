"""Stage ``v3`` (v0.3): key-compromise-constrained FARE with a signed assurance floor (D-34..D-37).

Pipeline (protocol EXECUTION everywhere except where "replay" is stated):
  1. sets        MIX, REV, F04, CORR, S01-S20 and the SENS conditions are regenerated from the v2 plan
                 and hash-checked against stage v2 (identical cases); KC key-compromise set (new seeds)
  2. explore     B3 and PROPOSED execute MIX, REV and KC once with the measurement probe
  3. calibrate   train/validation only, three constraints (tau, eps, kappa): PROPOSED v0.3 (floor
                 calibrated), B3F, B3 for every cell; pre-specified variants at the primary cell
  4. confirm     MIX, REV and KC test splits re-executed by B3, B3F, PROPOSED_v02 (frozen v0.2) and
                 PROPOSED (v0.3); replay(explore) must equal every executed decision
  5. designed    F04 and CORR (correlated compromise), same systems
  6. sensitivity frozen primary-cell policies on the pre-specified SENS conditions (incl. outage)
  7. families    S01-S20 with REAL QR PNG for B3, B3F and PROPOSED
Raw artifacts: results/raw/v3/; derived: results/processed/v3/ (``analysis_v3``).
"""
from __future__ import annotations

import json
import time

import pandas as pd

from ..config import ROOT, config_hash, deep_merge, file_hashes
from ..data.scenario_generator import generate_mix
from ..scenarios.registry import expected_property, verdict
from . import calibration_v2 as cv2
from . import calibration_v3 as cv3
from .calibration import b3f_params
from .replay import Replayer, validate_replay
from .runner import join_truth, run_parallel, truth_cols, write_jsonl
from .v2 import SLIM, build_sets_v2, manifest_rows

EXPLORE_SYSTEMS = ["B3", "PROPOSED"]
LABELS = ["B3", "B3F", "PROPOSED_v02", "PROPOSED"]


def cells_v3(v3: dict) -> list[tuple[float, float, float]]:
    p = v3["primary_cell"]
    cells = [(p["tau"], p["eps"], k) for k in v3["kappa_grid"]]
    cells += [(t, e, p["kappa"]) for t in v3["tau_grid"] for e in v3["eps_grid"] if (t, e, p["kappa"]) not in cells]
    return cells


def build_kc(cfg: dict) -> list[dict]:
    ks = cfg["experiment_plan"]["v3"]["key_compromise_set"]
    kcfg = deep_merge(cfg, {"scenarios": ks["overrides"]})
    per = ks["cases"] // len(ks["seeds"])
    return [dict(c, family="KC") for s in ks["seeds"] for c in generate_mix(kcfg, s, per)]


def specs(cfg: dict, calib: dict) -> dict[str, dict]:
    c = calib["primary"]
    p, f, b = calib["proposed"][c], calib["b3f"][c], calib["b3"][c]
    out = {}
    if b["feasible"]:
        out["B3"] = {"system": "B3", "b3_age": b["max_age_s"]}
    if f["feasible"]:
        fp = b3f_params(cfg, f["max_age_s"], f["rule"])
        out["B3F"] = {"system": "B3F", "prop": {"weights": list(fp.weights), "step_up": fp.step_up, "defer": fp.defer},
                      "policy_age": fp.max_age_s, "params": fp}
    v02 = calib["v02"]
    out["PROPOSED_v02"] = {"system": "PROPOSED", "prop": v02, "policy_age": v02["max_age_s"], "label": "PROPOSED_v02",
                           "params": cv2.params_of(v02)}
    if p["feasible"]:
        out["PROPOSED"] = {"system": "PROPOSED", "prop": p, "policy_age": p["max_age_s"], "params": cv3.params_of(p)}
    return out


def replay_decisions(label: str, spec: dict, rows: dict[str, pd.DataFrame], cfg: dict):
    if label == "B3":
        return Replayer(rows["B3"], cfg).baseline(True, spec["b3_age"])
    return Replayer(rows["PROPOSED"], cfg).proposed(spec["params"])


def execute(cfg, spec, cases, rt, mode, tag, probe=False, keep=None, workers=None):
    rows, qm = run_parallel(cfg, spec["system"], cases, rt, mode, probe, tag, b3_age=spec.get("b3_age"),
                            prop=spec.get("prop"), policy_age=spec.get("policy_age"), label=spec.get("label"),
                            keep=keep, workers=workers)
    return rows, qm


def run_stage_v3(cfg: dict, log=print, stage: str = "v3") -> dict:
    plan = cfg["experiment_plan"]
    v3 = plan["v3"]
    st = plan["stages"][stage]
    raw, proc = ROOT / "results" / "raw" / stage, ROOT / "results" / "processed" / stage
    raw.mkdir(parents=True, exist_ok=True)
    proc.mkdir(parents=True, exist_ok=True)
    rt = ROOT / cfg["default"]["runtime_dir"] / stage
    t_start = time.time()
    prov = {"stage": stage, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seeds": st["seeds"]}

    # 1. sets ---------------------------------------------------------------------------------
    sets = build_sets_v2(cfg, stage)
    mix, rev, f04, corr, sens_all, fam = sets
    sens = {k: sens_all[k] for k in v3["sensitivity_conditions"]}
    kc = build_kc(cfg)
    mdir = ROOT / "data" / "manifests"
    hashes = {name: write_jsonl(mdir / f"{stage}_{name}.jsonl", rows) for name, rows in manifest_rows(sets).items()}
    hashes["kc"] = write_jsonl(mdir / f"{stage}_kc.jsonl", kc)
    v2_hashes = json.loads((ROOT / "results" / "processed" / "v2" / "stage_provenance.json").read_text(encoding="utf-8"))["manifest_sha256"]
    same = {k: hashes[k] == v2_hashes.get(k) for k in v2_hashes}
    prov.update(manifest_sha256=hashes, identical_to_v2=same)
    pd.DataFrame(kc)[["case_id", "split"]].to_csv(ROOT / "data" / "splits" / f"{stage}_kc_splits.csv", index=False)
    n_kc_att = sum(c["attack"] == "compromise" for c in kc)
    log(f"[{stage}] sets: mix={len(mix)} rev={len(rev)} kc={len(kc)} ({n_kc_att} compromise attempts) f04={len(f04)} "
        f"corr={len(corr)} sens={sum(map(len, sens.values()))} ({len(sens)} conditions) families={len(fam)}; "
        f"identical to v2: {same}")

    # 2. explore -----------------------------------------------------------------------------
    explore = {"mix": {}, "rev": {}, "kc": {}}
    for set_, cases in (("mix", mix), ("rev", rev), ("kc", kc)):
        for s in EXPLORE_SYSTEMS:
            t0 = time.time()
            rows, _ = run_parallel(cfg, s, cases, rt, st["transport"], True, f"explore_{set_}")
            explore[set_][s] = join_truth(rows, cases).assign(set=set_)
            log(f"[{stage}] explore {set_} {s}: {len(rows)} attempts in {time.time() - t0:.0f}s")
    pd.concat([d for v in explore.values() for d in v.values()]).to_json(raw / "trials_explore.jsonl", orient="records", lines=True)

    # 3. calibrate ---------------------------------------------------------------------------
    sp = lambda set_, s, split: explore[set_][s][explore[set_][s]["split"] == split]
    tv = lambda s: {k: {sp_: sp(k, s, sp_) for sp_ in ("train", "validation")} for k in ("mix", "rev", "kc")}
    va = lambda s: {k: sp(k, s, "validation") for k in ("mix", "rev", "kc")}
    cells = cells_v3(v3)
    pc = v3["primary_cell"]
    primary = cv3.cell(pc["tau"], pc["eps"], pc["kappa"])
    t0 = time.time()
    v2cal = json.loads((ROOT / v3["v02_calibration"]).read_text(encoding="utf-8"))
    v02 = v2cal["proposed"][v2cal["primary"]]
    calib = {"cells": [cv3.cell(*c) for c in cells], "primary": primary,
             "proposed": cv3.calibrate_proposed_v3(tv("PROPOSED"), cfg, cells),
             "b3f": cv3.calibrate_b3f_v3(va("PROPOSED"), cfg, cells),
             "b3": cv3.calibrate_b3_v3(va("B3"), cfg, cells),
             "v02": dict(v02, assurance_floor="none"), "b3f_v02": v2cal["b3f"][v2cal["primary"]]}
    prim = [(pc["tau"], pc["eps"], pc["kappa"])]
    calib["variants"] = {
        "v0.3 (floor calibrated, 4 features)": calib["proposed"][primary],
        "floor forced: none (score only)": cv3.calibrate_proposed_v3(tv("PROPOSED"), cfg, prim, floors=["none"])[primary],
        "floor forced: uv_available": cv3.calibrate_proposed_v3(tv("PROPOSED"), cfg, prim, floors=["uv_available"])[primary],
        "floor forced: all": cv3.calibrate_proposed_v3(tv("PROPOSED"), cfg, prim, floors=["all"])[primary],
        "with staleness x value (5 features)": cv3.calibrate_proposed_v3(tv("PROPOSED"), cfg, prim, n_features=5)[primary],
        "no key-compromise constraint (kappa = 1)": calib["proposed"][cv3.cell(pc["tau"], pc["eps"], 1.0)],
        "v0.2 operating point (frozen)": calib["v02"],
    }
    (proc / "calibration.json").write_text(json.dumps(calib, indent=2, default=float))
    P = calib["proposed"][primary]
    log(f"[{stage}] calibration ({time.time() - t0:.0f}s) primary {primary}: PROPOSED floor={P.get('assurance_floor')} "
        f"w={P.get('weights')} age={P.get('max_age_s')} {P.get('step_up')}/{P.get('defer')} val UAR={P.get('val_UAR')} "
        f"EXP={P.get('val_EXP')} KC={P.get('val_KC')} LDSR={P.get('val_LDSR')} | B3F {calib['b3f'][primary]} | "
        f"B3 {calib['b3'][primary]}")
    log(f"[{stage}] variants: " + "; ".join(f"{k}: floor={v.get('assurance_floor')} w={v.get('weights')} "
                                            f"val LDSR={v.get('val_LDSR')} KC={v.get('val_KC')}" if v.get("feasible", True)
                                            else f"{k}: infeasible" for k, v in calib["variants"].items()))

    # 4. confirm (test) ------------------------------------------------------------------------
    S = specs(cfg, calib)
    test = {k: [c for c in cs if c["split"] == "test"] for k, cs in (("mix", mix), ("rev", rev), ("kc", kc))}
    confirm, cons = [], {}
    for label, spec in S.items():
        for set_, cases in test.items():
            rows, _ = execute(cfg, spec, cases, rt, st["transport"], f"confirm_{set_}")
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
            rows, _ = execute(cfg, spec, cases, rt, st["transport"], name.lower())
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
            rows, _ = execute(cfg, spec, cases, rt, st["transport"], "sens", keep=SLIM + ["has_uv"])
            sens_rows.append(join_truth(rows, cases).assign(condition=name))
        log(f"[{stage}] sensitivity {name}: {len(cases)} cases x {len(S)} systems ({time.time() - t0:.0f}s)")
    sens_df = pd.concat(sens_rows)
    sens_df.to_json(raw / "trials_sensitivity.jsonl", orient="records", lines=True)

    # 7. families with REAL QR PNG -------------------------------------------------------------
    fam_rows, qms = [], []
    for label in ("B3", "B3F", "PROPOSED"):
        if label in S:
            rows, q = execute(cfg, S[label], fam, rt, "png", "families", workers=4)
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
    prov.update(replay_validation_confirm=cons, calibration_primary=primary, config_hash=config_hash(cfg),
                runtime_s=time.time() - t_start, config_files=file_hashes(sorted((ROOT / "config").glob("*.yaml"))),
                truth_columns=truth_cols(), kc_compromise_attempts=n_kc_att,
                families_fail=int((fam_df["verdict"] == "FAIL").sum()))
    (proc / "stage_provenance.json").write_text(json.dumps(prov, indent=2, default=str))
    log(f"[{stage}] done in {time.time() - t_start:.0f}s")
    return prov
