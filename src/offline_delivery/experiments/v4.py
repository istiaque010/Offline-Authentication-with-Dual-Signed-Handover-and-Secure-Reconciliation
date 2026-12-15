"""Stage ``v4`` (v0.4): confirmatory study of the mandatory assurance floor on FRESH cases (D-39..D-42).

No calibration happens here: the three policies are frozen (config ``v4.frozen_policies``, asserted equal
to the stored v0.3 selections) and every v4 case is an evaluation case.
  1. freshness  every v4 seed is checked against all existing manifests and the v0.1 sensitivity seeds
  2. sets       MIX, REV, KC, per-outage MIX/KC/REV, CORR, S01-S20 from the fresh seeds
  3. execute    B3F, PROPOSED_v03, PROPOSED_v04 on every set (protocol EXECUTION, measurement probe on);
                replay of each system's own probe rows must reproduce its decisions
  4. families   S01-S20 with REAL QR PNG for B3F and PROPOSED_v04
Raw artifacts: results/raw/v4/; derived: results/processed/v4/ (``analysis_v4``).
"""
from __future__ import annotations

import glob
import json
import time

import pandas as pd

from ..config import ROOT, config_hash, deep_merge, file_hashes
from ..data.scenario_generator import Generator, generate_families, generate_mix
from ..scenarios.registry import expected_property, verdict
from . import calibration_v3 as cv3
from .calibration import b3f_params
from .replay import Replayer, validate_replay
from .runner import join_truth, run_parallel, truth_cols, write_jsonl
from .v3 import execute

LABELS = ["B3F", "PROPOSED_v03", "PROPOSED_v04"]
KEEP = ["case_id", "system", "decision", "reason", "fare_level", "handover_state", "status_age_s", "risk", "run",
        "has_uv", "pre_decision", "pre_reason", "policy_assurance_floor", "probe_sig_ok", "probe_uv",
        "failed_attempts", "clock_unc_s"]


def frozen_specs(cfg: dict) -> dict[str, dict]:
    """The three frozen policies; their config literals must equal the stored v0.3 selections."""
    v4 = cfg["experiment_plan"]["v4"]
    fp = v4["frozen_policies"]
    cal = json.loads((ROOT / v4["frozen_from"]).read_text(encoding="utf-8"))
    stored = {"PROPOSED_v04": cal["variants"]["floor forced: all"], "PROPOSED_v03": cal["proposed"][cal["primary"]],
              "B3F": cal["b3f"][cal["primary"]]}
    for k, sel in fp.items():
        bad = {x: (v, stored[k].get(x)) for x, v in sel.items() if stored[k].get(x) != v}
        if bad:
            raise RuntimeError(f"frozen policy {k} differs from {v4['frozen_from']}: {bad}")
    b = b3f_params(cfg, fp["B3F"]["max_age_s"], fp["B3F"]["rule"])
    out = {"B3F": {"system": "B3F", "prop": {"weights": list(b.weights), "step_up": b.step_up, "defer": b.defer},
                   "policy_age": b.max_age_s, "params": b}}
    for k in ("PROPOSED_v03", "PROPOSED_v04"):
        out[k] = {"system": "PROPOSED", "prop": fp[k], "policy_age": fp[k]["max_age_s"], "label": k,
                  "params": cv3.params_of(fp[k])}
    return out


def v4_seeds(cfg: dict) -> list[int]:
    fs = cfg["experiment_plan"]["v4"]["fresh_seeds"]
    o = fs["outage"]
    s = list(fs["mix"]) + list(fs["rev"]["seeds"]) + list(fs["kc"]["seeds"]) + [fs["families"]]
    s += [o["seed_base"] + 10 * i + j for i in range(len(o["levels_h"])) for j in (1, 2, 3)]
    return s + [fs["corr"]["seed_base"] + 10 * j for j in range(len(v4_corr_grid(cfg)))]


def check_fresh(cfg: dict) -> dict:
    """Every v4 seed must be absent from all earlier manifests and from the v0.1 ST01 seeds (seed + 500)."""
    prior = set()
    for f in glob.glob(str(ROOT / "data" / "manifests" / "*.jsonl")):
        if f.replace("\\", "/").rsplit("/", 1)[-1].startswith("v4"):
            continue
        with open(f, encoding="utf-8") as fh:
            prior |= {json.loads(line).get("seed") for line in fh}
    for name, st in cfg["experiment_plan"]["stages"].items():
        if not name.startswith("v4"):
            prior |= set(st["seeds"]) | {s + 500 for s in st["seeds"]}
    prior.discard(None)
    mine = v4_seeds(cfg)
    clash = sorted(set(mine) & prior)
    if clash or len(set(mine)) != len(mine):
        raise RuntimeError(f"v4 seeds are not fresh/unique: {clash}")
    return {"v4_seeds": sorted(mine), "prior_seeds_checked": len(prior), "overlap": clash}


def v4_corr_grid(cfg):
    cc = cfg["experiment_plan"]["v2"]["correlated_compromise"]
    return [(s, b) for s in cc["device_theft_share"] for b in cc["unlock_bypass_given_theft"]]


def build_sets_v4(cfg: dict, stage: str = "v4") -> dict[str, list[dict]]:
    plan = cfg["experiment_plan"]
    v4, fs = plan["v4"], plan["v4"]["fresh_seeds"]
    st = plan["stages"][stage]
    kc_cfg = deep_merge(cfg, {"scenarios": plan["v3"]["key_compromise_set"]["overrides"]})
    rev_cfg = deep_merge(cfg, {"scenarios": {"revocation": {"hazard_per_hour": fs["rev"]["revocation_hazard_per_hour"]}}})
    per = lambda n, seeds: n // len(seeds)
    sets = {
        "mix": [c for s in fs["mix"] for c in generate_mix(cfg, s, per(st["cases"], fs["mix"]))],
        "rev": [dict(c, family="REV") for s in fs["rev"]["seeds"] for c in generate_mix(rev_cfg, s, per(fs["rev"]["cases"], fs["rev"]["seeds"]))],
        "kc": [dict(c, family="KC") for s in fs["kc"]["seeds"] for c in generate_mix(kc_cfg, s, per(fs["kc"]["cases"], fs["kc"]["seeds"]))],
    }
    o = fs["outage"]
    for i, h in enumerate(o["levels_h"]):
        ov = {"outage_hours": [h]}
        for j, (k, c_, n) in enumerate((("mix", cfg, o["mix_cases"]), ("kc", kc_cfg, o["kc_cases"]), ("rev", rev_cfg, o["rev_cases"])), 1):
            cs = generate_mix(deep_merge(c_, {"scenarios": ov}), o["seed_base"] + 10 * i + j, n)
            sets[f"out_{k}_{h}h"] = [dict(c, condition=f"outage_{h}h") for c in cs]
    cc = plan["v2"]["correlated_compromise"]
    corr = []
    for j, (share, bypass) in enumerate(v4_corr_grid(cfg)):
        model = {"mode": "correlated", "device_theft_share": share, "unlock_bypass_given_theft": bypass,
                 "uv_given_remote_exfiltration": cc["uv_given_remote_exfiltration"]}
        g = Generator(deep_merge(cfg, {"scenarios": {"compromise_model": model}}), fs["corr"]["seed_base"] + 10 * j, prefix="K")
        for _ in range(cc["cases_per_condition"]):   # identical construction to v2 CORR (build_sets_v2), fresh seeds
            c = g.mix_case(100, 5, outage_h=1.0, family="CORR")
            c.update(customer_id=f"CUS-{c['case_id']}", attack="compromise", revocation="none", revocation_at=None,
                     revocation_reason=None, device_class="uv")
            c["uv_compromised"] = g._uv_stolen(c)
            c.update(theft_share=share, unlock_bypass=bypass,
                     p_uv_given_key=share * bypass + (1 - share) * cc["uv_given_remote_exfiltration"])
            corr.append(g._finalize(c))
    sets["corr"] = corr
    sets["families"] = generate_families(cfg, fs["families"], st["qr_subsample_per_family"] or 1)
    return sets


def run_stage_v4(cfg: dict, log=print, stage: str = "v4") -> dict:
    plan = cfg["experiment_plan"]
    st = plan["stages"][stage]
    raw, proc = ROOT / "results" / "raw" / stage, ROOT / "results" / "processed" / stage
    raw.mkdir(parents=True, exist_ok=True)
    proc.mkdir(parents=True, exist_ok=True)
    rt = ROOT / cfg["default"]["runtime_dir"] / stage
    t_start = time.time()
    prov = {"stage": stage, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    earlier = sorted(p for s in ("main", "v2", "v3") for p in (ROOT / "results" / "processed" / s).glob("*.*"))
    prov["earlier_results_sha256_before"] = file_hashes(earlier)

    # 1-2. freshness and sets ------------------------------------------------------------------
    prov["freshness"] = check_fresh(cfg)
    S = frozen_specs(cfg)
    prov["frozen_policies"] = plan["v4"]["frozen_policies"]
    sets = build_sets_v4(cfg, stage)
    mdir = ROOT / "data" / "manifests"
    prov["manifest_sha256"] = {k: write_jsonl(mdir / f"{stage}_{k}.jsonl", v) for k, v in sets.items()}
    n_kc = sum(c["attack"] == "compromise" for c in sets["kc"])
    log(f"[{stage}] fresh seeds OK ({prov['freshness']['prior_seeds_checked']} prior seeds checked); sets: "
        + ", ".join(f"{k}={len(v)}" for k, v in sets.items()) + f"; KC compromise attempts={n_kc}")

    # 3. execute every frozen system on every evaluation set -----------------------------------
    trials, cons = [], {}
    extra = ["case_id", "theft_share", "unlock_bypass", "p_uv_given_key"]
    for name, cases in sets.items():
        if name == "families":
            continue
        t0 = time.time()
        for label, spec in S.items():
            rows, _ = execute(cfg, spec, cases, rt, st["transport"], name, probe=True, keep=KEEP)
            d = join_truth(rows, cases).assign(set=name)
            if name == "corr":
                d = d.merge(pd.DataFrame(cases)[extra], on="case_id")
            cons[f"{label}/{name}"] = validate_replay(d, Replayer(d, cfg).proposed(spec["params"]))
            trials.append(d)
        bad = {k: v for k, v in cons.items() if k.endswith("/" + name) and v["mismatches"]}
        log(f"[{stage}] {name}: {len(cases)} cases x {len(S)} systems in {time.time() - t0:.0f}s; replay mismatches: "
            f"{sum(v['mismatches'] for k, v in cons.items() if k.endswith('/' + name))}" + (f" {bad}" if bad else ""))
    ev = pd.concat(trials, ignore_index=True)
    ev.to_json(raw / "trials_eval.jsonl", orient="records", lines=True)

    # 4. families with REAL QR PNG -------------------------------------------------------------
    fam = sets["families"]
    fam_rows, qms = [], []
    for label in ("B3F", "PROPOSED_v04"):
        rows, q = execute(cfg, S[label], fam, rt, "png", "families", workers=4)
        fam_rows += rows
        qms += q
    fam_df = join_truth(fam_rows, fam)
    fam_df["system"] = fam_df["system"].replace({"PROPOSED_v04": "PROPOSED"})   # registry verdicts are keyed by system
    fam_df["verdict"], fam_df["verdict_detail"] = zip(*[verdict(f, s, r) for f, s, r in
                                                        zip(fam_df["family"], fam_df["system"], fam_df.to_dict("records"))])
    fam_df["system"] = fam_df["system"].replace({"PROPOSED": "PROPOSED_v04"})
    fam_df["expected_property"] = fam_df["family"].map(expected_property)
    fam_df.to_json(raw / "trials_families.jsonl", orient="records", lines=True)
    pd.DataFrame(qms).to_csv(raw / "qr_measurements_protocol.csv", index=False)
    log(f"[{stage}] families (QR png): {fam_df.groupby(['system', 'verdict']).size().to_dict()}")

    prov.update(replay_validation=cons, replay_mismatches_total=sum(v["mismatches"] for v in cons.values()),
                kc_compromise_attempts=n_kc, families_fail=int((fam_df["verdict"] == "FAIL").sum()),
                config_hash=config_hash(cfg), config_files=file_hashes(sorted((ROOT / "config").glob("*.yaml"))),
                truth_columns=truth_cols(), runtime_s=time.time() - t_start)
    prov["earlier_results_unchanged"] = file_hashes(earlier) == prov["earlier_results_sha256_before"]
    (proc / "stage_provenance.json").write_text(json.dumps(prov, indent=2, default=str))
    log(f"[{stage}] done in {time.time() - t_start:.0f}s; replay mismatches={prov['replay_mismatches_total']}; "
        f"earlier results unchanged={prov['earlier_results_unchanged']}")
    return prov
