"""Stage ``v6``: scenario-based evaluation under normal, disrupted and adversarial conditions (D-48).

All policies are FROZEN (config ``v6.systems``); every seed is fresh (asserted). Parts:
  A  end-to-end protocol EXECUTION per system: normal, outage x delayed revocation, stolen key by
     outage, six single-attack sets (SAR = full, as deployed)
  B  delayed synchronisation: revocation adjudication by every SAR mode vs upload delay
  C  concurrent conflicting claims (4 processes) and duplicate uploads by every SAR mode
  D  compromised courier: five upload-level attacks + honest control, per system, identical cases
  E  crash recovery (full SAR)
  F  SAR throughput / latency / storage per SAR mode
Raw artifacts: results/raw/v6/; derived: results/processed/v6/ (``analysis_v6``).
"""
from __future__ import annotations

import glob
import json
import secrets
import shutil
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

from ..actors.runner import World
from ..actors.server import Server
from ..config import ROOT, config_hash, deep_merge, file_hashes
from ..constants import DOMAIN_UPLOAD
from ..crypto.canonical import decode_canonical, encode_canonical
from ..crypto.keys import KeyPair
from ..data.scenario_generator import Generator, generate_mix
from ..protocol import aoap, dshr
from ..protocol.messages import seal
from ..transport.offline_channel import QrSettings
from .benchmarks import UploadFactory, _profiles, sar_batch_crash_restart, sar_crash_restart, sar_queue
from .runner import _fare_cfg, join_truth, write_jsonl
from .v3 import execute
from .v4 import frozen_specs

SYSTEMS = ["B1", "B2", "B3", "B3F", "FARE_v03", "FARE"]
KEEP = ["case_id", "system", "decision", "reason", "fare_level", "handover_state", "status_age_s", "has_uv", "sar_final",
        "sar_decisions", "fulfillments", "n_events", "t_auth_ms", "t_total_ms", "t_sar_ms", "run"]
H = 3600
T_RECON = 2_000_000


def system_specs(cfg: dict) -> dict[str, dict]:
    fz = frozen_specs(cfg)
    out = {}
    for name, d in cfg["experiment_plan"]["v6"]["systems"].items():
        if "frozen" in d:
            out[name] = dict(fz[d["frozen"]], label=name)
        else:
            out[name] = {"system": d["system"], "b3_age": d.get("b3_age_s"), "label": name}
    return out


def v6_seeds(cfg: dict) -> list[int]:
    c = cfg["experiment_plan"]["v6"]["conditions"]
    o, k = c["outage_revocation"], c["stolen_key_by_outage"]
    s = [c["normal"]["seed"]]
    s += [o["seed_base"] + 10 * i + j for i in range(len(o["levels_h"])) for j in range(len(o["hazards_per_h"]))]
    s += [k["seed_base"] + i for i in range(len(k["levels_h"]))]
    s += [c["adversarial"]["seed_base"] + 1 + i for i in range(len(c["adversarial"]["attacks"]))]
    s += [c["delayed_sync"]["seed_base"] + i for i in range(len(c["delayed_sync"]["upload_delay_h"]))]
    s += [c["conflicts"]["seed"]]
    s += [c["compromised_courier"]["seed_base"] + i for i in range(len(c["compromised_courier"]["attacks"]) + 1)]
    s += [c["performance"]["seed_base"] + i for i in range(c["performance"]["repetitions"])]
    return s


def check_fresh(cfg: dict) -> dict:
    prior = set()
    for f in glob.glob(str(ROOT / "data" / "manifests" / "*.jsonl")):
        if Path(f).name.startswith("v6"):
            continue
        with open(f, encoding="utf-8") as fh:
            prior |= {json.loads(line).get("seed") for line in fh}
    for name, st in cfg["experiment_plan"]["stages"].items():
        if not name.startswith("v6"):
            prior |= set(st["seeds"]) | {s + 500 for s in st["seeds"]}
    prior.discard(None)
    mine = v6_seeds(cfg)
    clash = sorted(set(mine) & prior)
    if clash or len(set(mine)) != len(mine):
        raise RuntimeError(f"v6 seeds are not fresh/unique: {clash}")
    return {"v6_seeds": sorted(mine), "prior_seeds_checked": len(prior), "overlap": clash}


# ------------------------------------------------------------------ part A sets
def build_sets_a(cfg: dict) -> dict[str, list[dict]]:
    plan = cfg["experiment_plan"]
    c = plan["v6"]["conditions"]
    kc_over = plan["v3"]["key_compromise_set"]["overrides"]
    sets = {}
    n = c["normal"]
    sets["normal"] = [dict(x, condition="normal") for x in
                      generate_mix(deep_merge(cfg, {"scenarios": n["overrides"]}), n["seed"], n["cases"])]
    o = c["outage_revocation"]
    for i, lvl in enumerate(o["levels_h"]):
        for j, hz in enumerate(o["hazards_per_h"]):
            ov = {"outage_hours": [lvl], "revocation": {"hazard_per_hour": hz}}
            name = f"outage_{lvl}h_hz{hz}"
            sets[name] = [dict(x, condition=name) for x in
                          generate_mix(deep_merge(cfg, {"scenarios": ov}), o["seed_base"] + 10 * i + j, o["cases"])]
    k = c["stolen_key_by_outage"]
    for i, lvl in enumerate(k["levels_h"]):
        name = f"stolen_key_{lvl}h"
        sets[name] = [dict(x, condition=name) for x in
                      generate_mix(deep_merge(cfg, {"scenarios": dict(kc_over, outage_hours=[lvl])}), k["seed_base"] + i, k["cases"])]
    a = c["adversarial"]
    kinds = list(cfg["scenarios"]["attack_mix"])
    for i, att in enumerate(a["attacks"]):
        ov = {"attack_rate": 1.0, "attack_mix": {kk: (1.0 if kk == att else 0.0) for kk in kinds}}
        name = f"attack_{att}"
        sets[name] = [dict(x, condition=name) for x in
                      generate_mix(deep_merge(cfg, {"scenarios": ov}), a["seed_base"] + 1 + i, a["cases"])]
    return sets


# ------------------------------------------------------------------ part B delayed sync
def delayed_sync(cfg: dict, root: Path, log=print) -> pd.DataFrame:
    c = cfg["experiment_plan"]["v6"]["conditions"]["delayed_sync"]
    modes = cfg["experiment_plan"]["v6"]["sar_modes"]
    prof = _profiles()
    rows = []
    for k, d_h in enumerate(c["upload_delay_h"]):
        rng = np.random.default_rng(c["seed_base"] + k)
        plan = [(int(rng.uniform(*c["handover_elapsed_h"]) * H), float(rng.exponential(1 / c["hazard_per_h"]) * H))
                for _ in range(c["packages"])]
        for mode in modes:
            d = root / f"sync_{d_h}_{mode}"
            shutil.rmtree(d, ignore_errors=True)
            s = Server(d, synchronous=cfg["default"]["sqlite"]["server_synchronous"])
            s.sar_mode = mode
            f = UploadFactory(s, cfg)
            t0 = time.perf_counter()
            for i, (el, toff) in enumerate(plan):
                ts = 1_000_000
                t_i = ts + max(60, el)
                t_up = t_i + int(d_h * H)
                rev = ts + max(1, int(toff))
                rev = rev if rev <= t_up else None
                p = f.package(ts, revoked_at=rev)
                out = s.reconcile(f.upload(p, t_i), t_up, prof)
                truth = "ACCEPTED" if rev is None or rev > t_i else "DISPUTED"
                rows.append({"upload_delay_h": d_h, "sar_mode": mode, "i": i, "truth": truth,
                             "revoked_by_upload": rev is not None, "revoked_after_handover": rev is not None and rev > t_i,
                             "decision": out["decision"], "reason": out["reason"], "latency_ms": out["latency_ms"],
                             "fulfillment_actions": s.fulfillment_actions(p["pkg"])})
            s.close()
            shutil.rmtree(d, ignore_errors=True)
            log(f"[v6] delayed sync delay={d_h} h mode={mode}: {len(plan)} packages in {time.perf_counter() - t0:.0f}s")
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ part C conflicts / duplicates
def _race_worker(args):
    db_dir, uploads, barrier_t, mode = args
    s = Server(Path(db_dir), synchronous="FULL")
    s.sar_mode = mode
    prof = _profiles()
    while time.time() < barrier_t:
        time.sleep(0.002)
    out = [s.reconcile(u, T_RECON, prof)["decision"] for u in uploads]
    s.close()
    return out


def conflicts(cfg: dict, root: Path, log=print) -> pd.DataFrame:
    c = cfg["experiment_plan"]["v6"]["conditions"]["conflicts"]
    modes = cfg["experiment_plan"]["v6"]["sar_modes"]
    prof = _profiles()
    rows = []
    for mode in modes:
        # (1) concurrent conflicting sessions: k distinct valid handovers per package, one per process
        d = root / f"race_{mode}"
        shutil.rmtree(d, ignore_errors=True)
        s = Server(d, synchronous="FULL")
        f = UploadFactory(s, cfg)
        per = [[] for _ in range(c["processes"])]
        pkgs = []
        for _ in range(c["packages"]):
            p = f.package()
            pkgs.append(p["pkg"])
            for k in range(c["conflicting_sessions"]):
                per[k % c["processes"]].append(f.upload(p, p["t0"] + 3600 + k))
        s.close()
        start = time.time() + 2
        with ProcessPoolExecutor(max_workers=c["processes"]) as ex:
            res = list(ex.map(_race_worker, [(str(d), per[k], start, mode) for k in range(c["processes"])]))
        s = Server(d)
        acts = [s.fulfillment_actions(p) for p in pkgs]
        flat = [x for r in res for x in r]
        rows.append({"scenario": "concurrent_conflicting_sessions", "sar_mode": mode, "packages": len(pkgs),
                     "submissions": len(flat), "k": c["conflicting_sessions"], "accepted": flat.count("ACCEPTED"),
                     "disputed": flat.count("DISPUTED"), "exactly_one": sum(a == 1 for a in acts),
                     "double_fulfilment_packages": sum(a > 1 for a in acts), "fulfilment_actions": sum(acts)})
        s.close()
        shutil.rmtree(d, ignore_errors=True)
        # (2) duplicate uploads (benign retries or malicious replays), sequential
        for k in c["duplicate_k"]:
            d = root / f"dup_{mode}_{k}"
            shutil.rmtree(d, ignore_errors=True)
            s = Server(d, synchronous="FULL")
            s.sar_mode = mode
            f = UploadFactory(s, cfg)
            ups = []
            for _ in range(c["packages"]):
                p = f.package()
                ups.append((p["pkg"], f.upload(p, p["t0"] + 3600)))
            order = np.random.default_rng(c["seed"] + k).permutation(len(ups) * k)
            subs = [ups[i % len(ups)] for i in order]
            dec = [s.reconcile(u, T_RECON, prof)["decision"] for _, u in subs]
            acts = [s.fulfillment_actions(p) for p, _ in ups]
            rows.append({"scenario": f"duplicate_uploads_k{k}", "sar_mode": mode, "packages": len(ups), "submissions": len(subs),
                         "k": k, "accepted": dec.count("ACCEPTED"), "disputed": dec.count("DISPUTED"),
                         "exactly_one": sum(a == 1 for a in acts), "double_fulfilment_packages": sum(a > 1 for a in acts),
                         "fulfilment_actions": sum(acts)})
            s.close()
            shutil.rmtree(d, ignore_errors=True)
        log(f"[v6] conflicts/duplicates mode={mode}: {rows[-3:]}")
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ part D compromised courier
def handover_cases(cfg: dict, seed: int, n: int) -> list[dict]:
    """Offline handovers intended to be authorizable by every system (UV device, status age <= 20 min, no
    attack, no revocation), so that upload-level attacks act on identical cases. FARE's score still defers
    about 1 % of them (D-49); those instances are reported as not applicable."""
    c2 = deep_merge(cfg, {"scenarios": {"attack_rate": 0.0, "revocation": {"hazard_per_hour": 0.0}}})
    g = Generator(c2, seed, prefix="H")
    rng = np.random.default_rng(seed)
    out = []
    for i in range(n):
        c = g.mix_case(10**6, 50, outage_h=1.0, lag_s=int(rng.integers(0, 600)), elapsed_s=int(rng.integers(60, 600)))
        c.update(device_class="uv", customer_id=f"HC-{seed}-{i}", condition="courier")
        out.append(c)
    return out


def _forge_record(body: dict, prof: dict, oac: dict, bob_key: KeyPair, forger: KeyPair) -> None:
    rec = body["record"]
    if prof["receipt"] == "signed":
        rec["sig_a"] = dshr.sign_receipt(forger, dshr.receipt_body(oac["order_id"], oac["package_id"], rec["t_i"],
                                                                   oac["pk_a"], oac["pk_b"]))
    elif prof["receipt"] == "dshr":
        rec["sig_da"] = dshr.sign_statement(forger, rec["stmt"])
        rec["sig_db"] = dshr.sign_statement(bob_key, rec["stmt"])


def _courier_job(args):
    from ..protocol.oac import open_oac
    cfg, label, spec, attack, cases, root = args
    w = World(Path(root), spec["system"], cfg, QrSettings.from_cfg(cfg["qr"], "bypass"), b3_max_age_s=spec.get("b3_age"),
              fare_override=_fare_cfg(cfg, spec.get("prop")), policy_max_age_s=spec.get("policy_age"))
    prof = w.profile
    rows = []
    forger = KeyPair.generate()
    pairs = attack in ("record_transplant", "fabricated_no_interaction")
    step = 2 if pairs else 1
    for i in range(0, len(cases) - step + 1, step):
        x = dict(cases[i], duplicate_uploads=0)
        r = {"system": label, "attack": attack, "case_id": x["case_id"]}
        try:
            if attack == "honest":
                rx = w.run_case(dict(x, duplicate_uploads=1))
                r.update(authorized=rx["decision"] == "AUTHORIZED", accepted=rx["fulfillments"] == 1,
                         upload_bytes=_upload_bytes(w, x), t_total_ms=rx["t_total_ms"])
            elif attack == "aborted_handover_claim":
                rx = w.run_case(dict(x, alice_withholds_ack=True, duplicate_uploads=1))
                r.update(authorized=rx["decision"] == "AUTHORIZED", accepted=rx["fulfillments"] >= 1)
            elif attack == "post_signature_tamper":
                rx = w.run_case(dict(x, tamper_dshr=True, duplicate_uploads=1))
                r.update(authorized=rx["decision"] == "AUTHORIZED", accepted=rx["fulfillments"] >= 1)
            elif attack == "forged_recipient_ack":
                rx = w.run_case(dict(x, alice_withholds_ack=True))
                r["authorized"] = rx["decision"] == "AUTHORIZED"
                bob = w._bobs[x["courier_id"]]
                (eid, up), = [(e, u) for e, u in bob.pending_uploads() if decode_canonical(u["b"])["oac"] is not None
                              and open_oac(w.server.public_key, decode_canonical(u["b"])["oac"])["package_id"] == x["package_id"]]
                body = decode_canonical(up["b"])
                _forge_record(body, prof, open_oac(w.server.public_key, body["oac"]), bob.key, forger)
                out = w.server.reconcile(seal(bob.key, DOMAIN_UPLOAD, body), x["t_reconnect"], w.profiles)
                r["accepted"] = out["decision"] == "ACCEPTED" and w.server.fulfillment_count(x["package_id"]) >= 1
                bob.mark_uploaded(eid, out["decision"])
            else:
                y = dict(cases[i + 1], courier_id=x["courier_id"], duplicate_uploads=0)
                rx = w.run_case(x)                      # template delivery X (completed, not uploaded)
                bob = w._bobs[x["courier_id"]]
                ux = [u for _, u in bob.pending_uploads()
                      if open_oac(w.server.public_key, decode_canonical(u["b"])["oac"])["package_id"] == x["package_id"]][0]
                bx = decode_canonical(ux["b"])
                if attack == "record_transplant":       # Y: recipient authenticated but withheld the ack
                    ry = w.run_case(dict(y, alice_withholds_ack=True))
                    r["authorized"] = rx["decision"] == "AUTHORIZED" and ry["decision"] == "AUTHORIZED"
                    uy = [u for _, u in bob.pending_uploads()
                          if open_oac(w.server.public_key, decode_canonical(u["b"])["oac"])["package_id"] == y["package_id"]][0]
                    body = decode_canonical(uy["b"])
                    body["record"] = bx["record"]
                    if prof["receipt"] == "basic":     # unsigned record: the courier simply edits its fields
                        body["record"] = dict(bx["record"], order_id=y["order_id"], package_id=y["package_id"],
                                              nonce=secrets.token_bytes(16))
                else:                                   # fabricated: Y never presented; courier holds Y's credential bytes
                    prov = w.provision_case(y)
                    r["authorized"] = rx["decision"] == "AUTHORIZED"
                    oy = open_oac(w.server.public_key, prov["oac"])
                    body = dict(bx, oac=prov["oac"], status=None)
                    t_i = y["t_decision"]
                    if prof["holder_proof"]:
                        ch = aoap.new_challenge(y["order_id"], y["package_id"], bob.pk, t_i - 30, "STANDARD")
                        body.update(challenge=ch, sig_a=aoap.sign_challenge(forger, ch), sig_uv=None, level="STANDARD_AUTH")
                    else:
                        ch = None
                    if prof["receipt"] == "basic":
                        body["record"] = {"t_i": t_i, "order_id": y["order_id"], "package_id": y["package_id"],
                                          "nonce": secrets.token_bytes(16)}
                    elif prof["receipt"] == "signed":
                        body["record"] = {"t_i": t_i, "sig_a": None}
                    else:
                        h_auth = dshr.transcript_hash(prov["oac"]["b"], ch, body["sig_a"], None, "STANDARD_AUTH")
                        body["record"] = {"t_i": t_i, "stmt": dshr.statement(y["order_id"], y["package_id"], ch["sid"], h_auth,
                                                                             t_i, oy["pk_a"], oy["pk_b"])}
                    _forge_record(body, prof, oy, bob.key, forger)
                out = w.server.reconcile(seal(bob.key, DOMAIN_UPLOAD, body), y["t_reconnect"], w.profiles)
                r["accepted"] = out["decision"] == "ACCEPTED" and w.server.fulfillment_count(y["package_id"]) >= 1
                r["reason"] = out["reason"]
        except Exception as exc:  # recorded, never silently dropped
            r.update(error=f"{type(exc).__name__}: {exc}")
        rows.append(r)
    w.close()
    return rows


def _upload_bytes(w: World, c: dict) -> int | None:
    rows = w._bobs[c["courier_id"]].db.execute("SELECT bundle_cbor FROM pending_records ORDER BY rowid DESC LIMIT 1").fetchone()
    return len(rows[0]) if rows else None


def compromised_courier(cfg: dict, specs: dict, root: Path, log=print) -> pd.DataFrame:
    c = cfg["experiment_plan"]["v6"]["conditions"]["compromised_courier"]
    attacks = ["honest"] + c["attacks"]
    jobs = []
    for k, att in enumerate(attacks):
        n = c["instances"] * (2 if att in ("record_transplant", "fabricated_no_interaction") else 1)
        cases = handover_cases(cfg, c["seed_base"] + k, n)
        for label, spec in specs.items():
            jobs.append((cfg, label, spec, att, cases, str(root / f"courier_{att}_{label}")))
    rows = []
    with ProcessPoolExecutor(max_workers=8) as ex:
        for r in ex.map(_courier_job, jobs):
            rows += r
    df = pd.DataFrame(rows)
    log(f"[v6] compromised courier: {len(df)} instances; errors={int(df.get('error', pd.Series(dtype=str)).notna().sum())}")
    return df


# ------------------------------------------------------------------ part F performance
def sar_performance(cfg: dict, root: Path, log=print) -> pd.DataFrame:
    c = cfg["experiment_plan"]["v6"]["conditions"]["performance"]
    modes = cfg["experiment_plan"]["v6"]["sar_modes"]
    sync = cfg["default"]["sqlite"]["server_synchronous"]
    prof = _profiles()
    rows = []
    for rep in range(c["repetitions"]):
        base = root / f"perf_{rep}"
        shutil.rmtree(base, ignore_errors=True)
        s = Server(base / "prepared", synchronous=sync)
        ups, _ = sar_queue(UploadFactory(s, cfg), c["sar_queue_events"], seed=c["seed_base"] + rep)
        s.close()
        db0 = sum(p.stat().st_size for p in (base / "prepared").glob("server.db*"))
        for mode in modes:
            for how in ("per_event", "batched"):
                d = base / f"{mode}_{how}"
                shutil.copytree(base / "prepared", d)
                s = Server(d, synchronous=sync)
                s.sar_mode = mode
                t0 = time.perf_counter()
                if how == "per_event":
                    lat = [s.reconcile(u, T_RECON, prof)["latency_ms"] for u in ups]
                else:
                    lat = [o["latency_ms"] for i in range(0, len(ups), 500) for o in s.reconcile_batch(ups[i:i + 500], T_RECON, prof)]
                dt = time.perf_counter() - t0
                s.close()
                db1 = sum(p.stat().st_size for p in d.glob("server.db*"))
                rows.append({"rep": rep, "sar_mode": mode, "commit": how, "events": len(ups), "seconds": dt,
                             "events_per_s": len(ups) / dt, "latency_p50_ms": float(np.median(lat)),
                             "latency_p95_ms": float(np.percentile(lat, 95)), "latency_p99_ms": float(np.percentile(lat, 99)),
                             "storage_bytes_per_event": (db1 - db0) / len(ups), "synchronous": sync})
                shutil.rmtree(d, ignore_errors=True)
        shutil.rmtree(base, ignore_errors=True)
        log(f"[v6] performance rep {rep}: {len(modes) * 2} runs")
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ stage
def run_stage_v6(cfg: dict, log=print, stage: str = "v6", parts: str = "ABCDEF") -> dict:
    plan = cfg["experiment_plan"]
    st = plan["stages"][stage]
    raw, proc = ROOT / "results" / "raw" / stage, ROOT / "results" / "processed" / stage
    raw.mkdir(parents=True, exist_ok=True)
    proc.mkdir(parents=True, exist_ok=True)
    rt = ROOT / cfg["default"]["runtime_dir"] / stage
    t_start = time.time()
    prov = {"stage": stage, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "parts": parts}
    earlier = sorted(p for s in ("main", "v2", "v3", "v4") for p in (ROOT / "results" / "processed" / s).glob("*.*"))
    prov["earlier_results_sha256_before"] = file_hashes(earlier)
    prov["freshness"] = check_fresh(cfg)
    S = system_specs(cfg)
    prov["systems"] = {k: {kk: vv for kk, vv in v.items() if kk != "params"} for k, v in S.items()}
    log(f"[{stage}] fresh seeds OK ({prov['freshness']['prior_seeds_checked']} prior seeds checked); systems {list(S)}")

    if "A" in parts:
        sets = build_sets_a(cfg)
        mdir = ROOT / "data" / "manifests"
        prov["manifest_sha256"] = {k: write_jsonl(mdir / f"{stage}_{k}.jsonl", v) for k, v in sets.items()}
        out = []
        for name, cases in sets.items():
            t0 = time.time()
            for label, spec in S.items():
                rows, _ = execute(cfg, spec, cases, rt, st["transport"], name, keep=KEEP)
                out.append(join_truth(rows, cases).assign(condition=name))
            log(f"[{stage}] A {name}: {len(cases)} cases x {len(S)} systems in {time.time() - t0:.0f}s")
        pd.concat(out, ignore_index=True).to_json(raw / "trials_scenarios.jsonl", orient="records", lines=True)
    if "B" in parts:
        delayed_sync(cfg, rt, log).to_csv(raw / "delayed_sync.csv", index=False)
    if "C" in parts:
        conflicts(cfg, rt, log).to_csv(raw / "conflicts.csv", index=False)
    if "D" in parts:
        compromised_courier(cfg, S, rt, log).to_csv(raw / "compromised_courier.csv", index=False)
    if "E" in parts:
        ce = cfg["experiment_plan"]["v6"]["conditions"]["crash_recovery"]
        crash = {"per_event": sar_crash_restart(cfg, rt, ce["per_event_trials"]),
                 "batch": sar_batch_crash_restart(cfg, rt, ce["batch_trials"], ce["batch_size"])}
        (raw / "crash_recovery.json").write_text(json.dumps(crash, indent=2))
        log(f"[{stage}] E crash recovery: {crash}")
    if "F" in parts:
        sar_performance(cfg, rt, log).to_csv(raw / "sar_performance.csv", index=False)
    prov.update(config_hash=config_hash(cfg), config_files=file_hashes(sorted((ROOT / "config").glob("*.yaml"))),
                runtime_s=time.time() - t_start)
    prov["earlier_results_unchanged"] = file_hashes(earlier) == prov["earlier_results_sha256_before"]
    p = proc / f"stage_provenance_{parts}.json"
    p.write_text(json.dumps(prov, indent=2, default=str))
    log(f"[{stage}] parts {parts} done in {time.time() - t_start:.0f}s; earlier results unchanged={prov['earlier_results_unchanged']}")
    return prov
