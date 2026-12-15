"""Stage ``v7b``: reconciliation judged against an independent oracle (docs/plans/STUDY3_*.md).

Histories come from ``v7b_histories``. This module turns them into real signed uploads and replays them through
each reconciliation design, recording final states. The oracle is applied only in ``analysis_v7``.
"""
from __future__ import annotations

import importlib.util
import json
import os
import pickle
import shutil
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

from ..actors.server import Server
from ..config import ROOT
from ..constants import DOMAIN_UPLOAD
from ..crypto.keys import KeyPair
from ..protocol import aoap, dshr
from ..protocol.messages import seal
from .benchmarks import UploadFactory, _profiles
from .v7b_histories import generate

H = 3600
SERVER_PY = ROOT / "src" / "offline_delivery" / "actors" / "server.py"


def build_uploads(f: UploadFactory, h: dict, forger: KeyPair) -> list[dict]:
    s = h["status_time"]
    p = f.package(s - 6 * H, revoked_at=None)
    if h["revocation_time"] is not None:
        f.s.add_revocation(f"V7R-{h['history_id']}", "order", p["order"], h["revocation_time"], "cancel")
    snap = f.s.snapshot(p["pkg"], s)
    by_session = {}
    oac = f.s.db.execute("SELECT oac_cbor FROM oacs WHERE package_id=?", (p["pkg"],)).fetchone()
    from ..protocol.oac import open_oac
    body = open_oac(f.s.public_key, p["oac_blob"])
    assert oac is not None
    for x in h["sessions"]:
        t_i = x["signed_time"]
        ch = aoap.new_challenge(p["order"], p["pkg"], p["bk"].public_bytes, t_i - 30, "STANDARD")
        sig_a = aoap.sign_challenge(p["ak"], ch)
        ha = dshr.transcript_hash(p["oac_blob"]["b"], ch, sig_a, None, "STANDARD_AUTH")
        st = dshr.statement(p["order"], p["pkg"], ch["sid"], ha, t_i, body["pk_a"], body["pk_b"])
        rec = {"t_i": t_i, "stmt": st, "sig_da": None, "sig_db": None}
        if x["recipient_ack"] != "withheld":
            rec["sig_da"] = dshr.sign_statement(forger if x["recipient_ack"] == "forged" else p["ak"], st)
            rec["sig_db"] = dshr.sign_statement(p["bk"], st)
        if x["evidence_altered"]:
            rec["t_i"] = t_i - H
        bundle = {"system": "PROPOSED", "courier_pk": p["bk"].public_bytes, "oac": p["oac_blob"], "status": snap,
                  "challenge": ch, "sig_a": sig_a, "sig_uv": None, "level": "STANDARD_AUTH", "record": rec}
        by_session[x["session"]] = {"upload": seal(p["bk"], DOMAIN_UPLOAD, bundle), "signed_time": t_i,
                                    "event_id": dshr.event_id(p["order"], p["pkg"], ch["sid"], body["pk_b"])}
    return [{"history_id": h["history_id"], "package_id": p["pkg"], "session": u["session"], "time": u["time"],
             "signed_time": by_session[u["session"]]["signed_time"], "event_id": by_session[u["session"]]["event_id"],
             "upload": by_session[u["session"]]["upload"]} for u in h["uploads"]]


def _prepare(args):
    cfg, stratum, seed, n, plan, root = args
    root = Path(root)
    shutil.rmtree(root, ignore_errors=True)
    s = Server(root / "prepared", synchronous="NORMAL")
    f = UploadFactory(s, cfg)
    forger = KeyPair.generate()
    hs = generate(stratum, seed, n, plan)
    subs = [u for h in hs for u in build_uploads(f, h, forger)]
    s.close()
    (root / "subs.pkl").write_bytes(pickle.dumps(subs))
    (root / "histories.json").write_text(json.dumps(hs))
    return stratum


def _order(subs: list[dict], order: int, seed: int) -> list[dict]:
    """Replay 0 keeps each history's arrival order. Others shuffle within each history."""
    if order == 0:
        return subs
    rng = np.random.default_rng(seed + 1000 * order)
    by: dict[str, list[dict]] = {}
    for u in subs:
        by.setdefault(u["history_id"], []).append(u)
    out = []
    for hid in by:
        lst = by[hid]
        times = [u["time"] for u in lst]
        for t, j in zip(times, rng.permutation(len(lst))):
            out.append(dict(lst[int(j)], time=t))
    return out


def _server_class(mutant: tuple[str, str] | None):
    if mutant is None:
        return Server
    src = SERVER_PY.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert src.count(mutant[0]) == 1, mutant[0]
    name = "offline_delivery.actors._mutated_server"
    spec = importlib.util.spec_from_loader(name, loader=None)
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = "offline_delivery.actors"
    sys.modules[name] = mod
    exec(compile(src.replace(mutant[0], mutant[1]), "mutated_server", "exec"), mod.__dict__)
    return mod.Server


def _race_worker(args):
    d, mode, uploads, start, mutant = args
    s = _server_class(mutant)(Path(d), synchronous="NORMAL")
    s.sar_mode = mode
    prof = _profiles()
    while time.time() < start:
        time.sleep(0.002)
    out = [(i, s.reconcile(u, t, prof)["decision"]) for i, u, t in uploads]
    s.close()
    return out


def replay(args):
    stratum, design, spec, order, seed, root, window_s, mutant = args
    root = Path(root)
    subs = _order(pickle.loads((root / "subs.pkl").read_bytes()), order, seed)
    d = root / f"run_{design}_{order}{'_m' if mutant else ''}"
    shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(root / "prepared", d)
    prof = _profiles()
    decisions: list[str | None] = [None] * len(subs)
    if stratum == "B12" and not spec["settlement"] and order == 0:
        rng = np.random.default_rng(seed)
        per: list[list] = [[] for _ in range(4)]
        for i, u in enumerate(subs):
            per[int(rng.integers(4))].append((i, u["upload"], u["time"]))
        start = time.time() + 1.5
        with ProcessPoolExecutor(max_workers=4) as ex:
            for res in ex.map(_race_worker, [(str(d), spec["sar_mode"], p, start, mutant) for p in per]):
                for i, dec in res:
                    decisions[i] = dec
    else:
        s = _server_class(mutant)(d, synchronous="NORMAL")
        s.sar_mode = spec["sar_mode"]
        if spec["settlement"]:
            first: dict[str, int] = {}
            for u in subs:
                first[u["history_id"]] = min(first.get(u["history_id"], u["time"]), u["time"])
            sched = sorted(range(len(subs)), key=lambda i: (first[subs[i]["history_id"]], subs[i]["history_id"], subs[i]["signed_time"], i))
            for i in sched:
                now = first[subs[i]["history_id"]] + window_s
                decisions[i] = s.reconcile(subs[i]["upload"], now, prof)["decision"]
        else:
            for i, u in enumerate(subs):
                decisions[i] = s.reconcile(u["upload"], u["time"], prof)["decision"]
        s.close()
    s = Server(d, synchronous="NORMAL")
    fulfilled = dict(s.db.execute("SELECT package_id, accepted_event_id FROM fulfillments").fetchall())
    actions = dict(s.db.execute("SELECT package_id, COUNT(*) FROM handover_events WHERE status='ACCEPTED' GROUP BY package_id").fetchall())
    s.close()
    by: dict[str, dict] = {}
    for u, dec in zip(subs, decisions):
        x = by.setdefault(u["history_id"], {"history_id": u["history_id"], "stratum": stratum, "design": design, "order": order,
                                            "decisions": {}, "package_id": u["package_id"], "eids": {}})
        x["eids"][u["event_id"]] = u["session"]
        if dec != "ALREADY_PROCESSED" and u["session"] not in x["decisions"]:
            x["decisions"][u["session"]] = dec
    rows = []
    for x in by.values():
        eid = fulfilled.get(x["package_id"])
        rows.append({"history_id": x["history_id"], "stratum": stratum, "design": design, "order": order,
                     "fulfilled": x["eids"].get(eid) if eid else None, "decisions": x["decisions"],
                     "actions": actions.get(x["package_id"], 0)})
    shutil.rmtree(d, ignore_errors=True)
    return rows


_CRASH_CHILD = r"""
import sys, pickle
from pathlib import Path
from offline_delivery.actors.server import Server
from offline_delivery.experiments.benchmarks import _profiles
d, f, mode, point, sar_mode, k = sys.argv[1:7]
s = Server(Path(d), synchronous="FULL")
s.sar_mode = sar_mode
ups = pickle.loads(Path(f).read_bytes())
if mode == "per_event":
    s.failpoint = point
    s.reconcile(ups[0], 2_000_000, _profiles())
else:
    inner, calls = s._commit_in_tx, [0]
    def counted(*a):
        calls[0] += 1
        s.failpoint = point if calls[0] == int(k) else None
        return inner(*a)
    s._commit_in_tx = counted
    s.reconcile_batch(ups, 2_000_000, _profiles())
"""


def _crash_job(args):
    cfg, design, sar_mode, point, mode, trials, batch, seed, root = args
    root = Path(root)
    shutil.rmtree(root, ignore_errors=True)
    s = Server(root / "srv", synchronous="FULL")
    f = UploadFactory(s, cfg)
    size = 1 if mode == "per_event" else batch
    groups = []
    for _ in range(trials):
        ps = [f.package() for _ in range(size)]
        groups.append(([p["pkg"] for p in ps], [f.upload(p, p["t0"] + H) for p in ps]))
    s.close()
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    rng = np.random.default_rng(seed)
    upf = root / "ups.pkl"
    crashed = atomic = recovered = 0
    for pkgs, ups in groups:
        upf.write_bytes(pickle.dumps(ups))
        k = int(rng.integers(1, size + 1))
        r = subprocess.run([sys.executable, "-c", _CRASH_CHILD, str(root / "srv"), str(upf), mode, point, sar_mode, str(k)],
                           env=env, capture_output=True, timeout=120)
        crashed += r.returncode == 17
        s = Server(root / "srv", synchronous="FULL")
        s.sar_mode = sar_mode
        visible = sum(s.fulfillment_count(p) for p in pkgs)
        atomic += visible == 0
        for u in ups:
            s.reconcile(u, 2_000_000, _profiles())
            s.reconcile(u, 2_000_000, _profiles())
        recovered += all(s.fulfillment_count(p) == 1 and s.fulfillment_actions(p) == 1 for p in pkgs)
        s.close()
    shutil.rmtree(root, ignore_errors=True)
    return {"design": design, "point": point, "mode": mode, "trials": trials, "crashed": crashed,
            "atomic_after_crash": atomic, "recovered_exactly_once": recovered}


def run(cfg: dict, study: dict, mode: str, log=print, workers: int = 12) -> None:
    plan = study["v7b"]
    n, base = plan["histories"][mode], plan["seed_base"][mode]
    stage = "v7b" if mode == "evaluation" else "v7b_dev"
    raw = ROOT / "results" / "raw" / stage
    raw.mkdir(parents=True, exist_ok=True)
    rt = ROOT / cfg["default"]["runtime_dir"] / stage
    t0 = time.time()
    seeds = {st: base + i for i, st in enumerate(plan["strata"])}
    with ProcessPoolExecutor(max_workers=workers) as ex:
        list(ex.map(_prepare, [(cfg, st, seeds[st], n, plan, str(rt / st)) for st in plan["strata"]]))
    log(f"[{stage}] prepared in {time.time() - t0:.0f}s")
    hs = []
    for st in plan["strata"]:
        hs += json.loads((rt / st / "histories.json").read_text())
    (raw / "histories.json").write_text(json.dumps(hs))
    window = plan["settlement_window_h"] * H
    jobs = []
    for st in plan["strata"]:
        orders = range(plan["order_replays"]) if st in plan["order_strata"] else [0]
        for design, spec in plan["designs"].items():
            for o in orders:
                jobs.append((st, design, spec, o, seeds[st], str(rt / st), window, None))
    with ProcessPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(replay, jobs))
    with open(raw / "decisions.jsonl", "w", encoding="utf-8") as fh:
        for rows in res:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
    log(f"[{stage}] replays done in {time.time() - t0:.0f}s")
    c = plan["crash"]
    cjobs, i = [], 0
    for d in c["designs"]:
        for point in c["points"]:
            for m in c["modes"]:
                cjobs.append((cfg, d, plan["designs"][d]["sar_mode"], point, m, c["trials"][mode], c["batch_size"],
                              c["seed_base"][mode] + i, str(rt / f"crash_{d}_{point}_{m}")))
                i += 1
    with ProcessPoolExecutor(max_workers=workers) as ex:
        crash = list(ex.map(_crash_job, cjobs))
    (raw / "crash.json").write_text(json.dumps(crash, indent=2))
    (raw / "seeds.json").write_text(json.dumps({"strata": seeds}, indent=2))
    log(f"[{stage}] complete in {time.time() - t0:.0f}s")
    if mode == "evaluation":
        shutil.rmtree(rt, ignore_errors=True)
