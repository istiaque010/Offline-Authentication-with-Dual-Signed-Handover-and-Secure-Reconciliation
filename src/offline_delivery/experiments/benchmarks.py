"""Performance and reconciliation benchmarks (F09-F14, QF01-QF03, T07, T09 stress).

All numbers are measured on this PC in software. QR results are software image
experiments (PNG encode -> pixels -> OpenCV decode), not camera measurements.
"""
from __future__ import annotations

import io
import multiprocessing as mp
import os
import secrets
import shutil
import subprocess
import sys
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

from ..actors.runner import World
from ..actors.server import Server
from ..baselines.proposed import all_profiles
from ..config import ROOT
from ..constants import DOMAIN_UPLOAD
from ..crypto.keys import KeyPair
from ..data.scenario_generator import Generator, generate_families
from ..protocol import aoap, dshr, fare
from ..protocol.messages import seal
from ..protocol.oac import open_oac
from ..transport import envelope as env
from ..transport.offline_channel import QrSettings
from ..transport.qr_codec import QrCapacityError, decode_image, decode_png, encode_png
from ..transport.qr_degradation import degrade

# ------------------------------------------------------------------ F09 component latency
def component_latency(cfg: dict, root: Path, reps: int = 1000) -> pd.DataFrame:
    w = World(root / "f09", "PROPOSED", cfg, QrSettings.from_cfg(cfg["qr"], "bypass"))
    c = generate_families(cfg, 4242, 1, ["S02"])[0]
    prov = w.provision_case(c)
    server_pk, oac_blob = w.server.public_key, prov["oac"]
    oac = open_oac(server_pk, oac_blob)
    alice_key = KeyPair.load(w.root / "alice" / c["customer_id"] / "keys" / "ska.key")
    bob_key = KeyPair.load(w.root / "bob" / c["courier_id"] / "keys" / "skb.key")
    pol = w.policy[0]
    rows = []

    def timeit(component, op, fn):
        for _ in range(reps):
            t0 = time.perf_counter_ns()
            fn()
            rows.append({"component": component, "operation": op, "latency_ms": (time.perf_counter_ns() - t0) / 1e6})

    timeit("OAC", "verify issuer signature + decode + schema", lambda: open_oac(server_pk, oac_blob))
    x = fare.FareInputs(1800, oac["value_krw"], oac["device_class"], 0, 100)
    timeit("FARE", "normalise features + score + level", lambda: fare.evaluate(x, pol))
    ch = aoap.new_challenge(oac["order_id"], oac["package_id"], bob_key.public_bytes, 0, "STANDARD")
    timeit("AOAP", "challenge generation (CSPRNG nonce/SID)",
           lambda: aoap.new_challenge(oac["order_id"], oac["package_id"], bob_key.public_bytes, 0, "STANDARD"))
    sig = aoap.sign_challenge(alice_key, ch)
    timeit("AOAP", "recipient signs challenge digest", lambda: aoap.sign_challenge(alice_key, ch))
    timeit("AOAP", "courier verifies response", lambda: aoap.verify_response(oac["pk_a"], ch, sig))
    h = dshr.transcript_hash(oac_blob["b"], ch, sig, None, "STANDARD_AUTH")
    st = dshr.statement(oac["order_id"], oac["package_id"], ch["sid"], h, 1, oac["pk_a"], oac["pk_b"])
    timeit("DSHR", "transcript hash + statement + recipient signature",
           lambda: dshr.sign_statement(alice_key, dshr.statement(oac["order_id"], oac["package_id"], ch["sid"],
                                                                 dshr.transcript_hash(oac_blob["b"], ch, sig, None, "STANDARD_AUTH"),
                                                                 1, oac["pk_a"], oac["pk_b"])))
    da = dshr.sign_statement(alice_key, st)
    timeit("DSHR", "courier verifies + countersigns",
           lambda: (dshr.verify_statement(oac["pk_a"], st, da), dshr.sign_statement(bob_key, st)))
    rec = {"stmt": st, "sig_da": da, "sig_db": dshr.sign_statement(bob_key, st)}
    timeit("DSHR", "verify both signatures (server side)", lambda: dshr.verify_dshr(rec))
    w.close()
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ F10 concurrency
def _conc_worker(args):
    cfg, root, n, start_at = args
    w = World(Path(root), "PROPOSED", cfg, QrSettings.from_cfg(cfg["qr"], "bypass"))
    g = Generator(cfg, int.from_bytes(secrets.token_bytes(2), "big"), prefix="K")
    cases = [g.family_case("S02") for _ in range(n)]
    while time.time() < start_at:
        time.sleep(0.005)
    out = []
    for c in cases:
        r = w.run_case(c)
        out.append({"t_auth_ms": r["t_auth_ms"], "t_total_ms": r["t_total_ms"], "decision": r["decision"]})
    w.close()
    return out


def concurrency(cfg: dict, root: Path, levels: list[int], per_worker: int) -> pd.DataFrame:
    rows = []
    for k in levels:
        start = time.time() + 2.0 + 0.2 * k
        with ProcessPoolExecutor(max_workers=k) as ex:
            res = list(ex.map(_conc_worker, [(cfg, str(root / f"f10_{k}_{i}"), per_worker, start) for i in range(k)]))
        for i, rr in enumerate(res):
            for r in rr:
                rows.append({"concurrent_sessions": k, "worker": i, **r})
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ QR benchmarks
def qr_payload_sweep(cfg: dict, sizes=(100, 200, 300, 400, 600, 800, 1000, 1200, 1500), reps: int = 15) -> pd.DataFrame:
    """QF01: encode/decode latency vs envelope bytes (single frame where capacity permits)."""
    rows = []
    q = cfg["qr"]
    for enc in ("base45", "base64url"):
        for n in sizes:
            for _ in range(reps):
                text = env.to_text(os.urandom(n), enc)
                try:
                    e = encode_png(text, q["ecc"], q["box_size"], q["border"])
                except QrCapacityError:
                    rows.append({"encoding": enc, "payload_bytes": n, "fits": False})
                    continue
                dec, dms = decode_png(e.png, q.get("decoder", "aruco"))
                rows.append({"encoding": enc, "payload_bytes": n, "fits": True, "text_chars": len(text), "qr_version": e.version,
                             "png_bytes": len(e.png), "encode_ms": e.encode_ms, "decode_ms": dms, "success": dec == text})
    return pd.DataFrame(rows)


def qr_degradation(cfg: dict, payload_bytes: int, seed: int = 7) -> pd.DataFrame:
    """QF02: decode success under seeded image degradations, fixed payload & ECC."""
    q, dq = cfg["qr"], cfg["qr"]["degradation"]
    rng = np.random.default_rng(seed)
    kinds = {"blur": dq["blur_sigma"], "noise": dq["noise_std"], "rotation": dq["rotation_deg"],
             "scale": dq["scale"], "jpeg": dq["jpeg_quality"]}
    rows = []
    for t in range(dq["trials_per_level"]):
        text = env.to_text(rng.bytes(payload_bytes), "base45")
        png = encode_png(text, q["ecc"], q["box_size"], q["border"]).png
        for kind, levels in kinds.items():
            for lv in levels:
                img = degrade(png, kind, lv, seed * 1000 + t)
                for decoder in ("aruco", "classic"):
                    rows.append({"kind": kind, "level": lv, "trial": t, "decoder": decoder,
                                 "success": decode_image(img, decoder) == text})
    return pd.DataFrame(rows)


def qr_ecc(cfg: dict, sizes=(200, 400, 600, 900), trials: int = 15, seed: int = 9) -> pd.DataFrame:
    """QF03: ECC level vs capacity (max single-QR envelope bytes) and decode success under
    a fixed moderate degradation (Gaussian noise std 60)."""
    q = cfg["qr"]
    rng = np.random.default_rng(seed)
    rows = []
    for ecc in ("L", "M", "Q", "H"):
        lo, hi = 1, 3000
        while lo < hi:  # binary search for single-QR capacity (base45, version <= 40)
            mid = (lo + hi + 1) // 2
            try:
                encode_png(env.to_text(np.random.default_rng(mid).bytes(mid), "base45"), ecc, 1, 1)
                lo = mid
            except QrCapacityError:
                hi = mid - 1
        for n in sizes:
            for t in range(trials):
                text = env.to_text(rng.bytes(n), "base45")
                try:
                    e = encode_png(text, ecc, q["box_size"], q["border"])
                except QrCapacityError:
                    rows.append({"ecc": ecc, "payload_bytes": n, "capacity_bytes": lo, "fits": False})
                    continue
                img = degrade(e.png, "noise", 60, seed * 100 + t)
                rows.append({"ecc": ecc, "payload_bytes": n, "capacity_bytes": lo, "fits": True, "qr_version": e.version,
                             "clean_success": decode_png(e.png)[0] == text, "noisy_success": decode_image(img) == text})
    return pd.DataFrame(rows)


# ------------------------------------------------------------------ SAR scaling / correctness
class UploadFactory:
    """Builds valid DSHR uploads through the same protocol functions Alice/Bob use, to
    populate large reconciliation queues quickly (server verification path unchanged)."""

    def __init__(self, server: Server, cfg: dict, n_customers: int = 200, n_couriers: int = 20):
        self.s, self.cfg = server, cfg
        self.policy = server.publish_policy(cfg["fare"], cfg["fare"]["policy"]["policy_id"], 1)
        self.customers = [(f"BC-{i}", KeyPair.generate()) for i in range(n_customers)]
        self.couriers = [(f"BK-{i}", KeyPair.generate()) for i in range(n_couriers)]
        for cid, k in self.customers:
            server.register_customer(cid, k.public_bytes, None, "software", 0)
        for cid, k in self.couriers:
            server.register_courier(cid, k.public_bytes)
        self.n = 0

    def package(self, t0: int = 1_000_000, revoked_at: int | None = None) -> dict:
        self.n += 1
        i = self.n
        cid, ck = self.customers[i % len(self.customers)]
        bid, bk = self.couriers[i % len(self.couriers)]
        order, pkg = f"BO-{i}", f"BP-{i}"
        self.s.create_order(order, pkg, cid, 30000, t0)
        self.s.assign(f"BA-{i}", order, pkg, bid, t0, t0 + 172800)
        if revoked_at:
            self.s.add_revocation(f"BR-{i}", "order", order, revoked_at, "cancel")
        snap = self.s.snapshot(pkg, t0)
        oac_blob = self.s.issue_oac(f"BOAC-{i}", order, t0, snap, self.policy)
        return {"order": order, "pkg": pkg, "ak": ck, "bk": bk, "oac_blob": oac_blob, "snap": snap, "t0": t0}

    def upload(self, p: dict, t_i: int, tamper: bool = False) -> dict:
        oac = open_oac(self.s.public_key, p["oac_blob"])
        ch = aoap.new_challenge(p["order"], p["pkg"], p["bk"].public_bytes, t_i - 30, "STANDARD")
        sig_a = aoap.sign_challenge(p["ak"], ch)
        h = dshr.transcript_hash(p["oac_blob"]["b"], ch, sig_a, None, "STANDARD_AUTH")
        st = dshr.statement(p["order"], p["pkg"], ch["sid"], h, t_i, oac["pk_a"], oac["pk_b"])
        rec = {"t_i": t_i, "stmt": st, "sig_da": dshr.sign_statement(p["ak"], st), "sig_db": dshr.sign_statement(p["bk"], st)}
        if tamper:
            rec["stmt"] = dict(st, t_i=t_i - 60)
            rec["t_i"] = t_i - 60
        bundle = {"system": "PROPOSED", "courier_pk": p["bk"].public_bytes, "oac": p["oac_blob"], "status": p["snap"],
                  "challenge": ch, "sig_a": sig_a, "sig_uv": None, "level": "STANDARD_AUTH", "record": rec}
        return seal(p["bk"], DOMAIN_UPLOAD, bundle)


def _profiles():
    from dataclasses import asdict
    return {k: asdict(v) for k, v in all_profiles().items()}


def sar_queue(f: UploadFactory, n: int, seed: int = 0) -> tuple[list, dict]:
    """Mixed reconciliation queue of exactly ``n`` events with known expected outcomes:
    1 % duplicate re-uploads, 1 % conflicting second sessions for an already-uploaded package,
    1 % tampered DSHR records (statement/signature mismatch); the rest valid and unique."""
    k = max(1, n // 100)
    n_pkg = n - 2 * k
    pk = [f.package() for _ in range(n_pkg)]
    ups = [f.upload(p, p["t0"] + 3600, tamper=i >= n_pkg - k) for i, p in enumerate(pk)]
    ups += [ups[i] for i in range(k)]                                        # duplicates
    ups += [f.upload(pk[i], pk[i]["t0"] + 3601) for i in range(k, 2 * k)]    # conflicting sessions
    order = np.random.default_rng(seed).permutation(len(ups))
    expect = {"ACCEPTED": n_pkg - k, "ALREADY_PROCESSED": k, "DISPUTED": k, "REJECTED": k, "fulfillments": n_pkg - k}
    return [ups[i] for i in order], expect


def sar_throughput(cfg: dict, root: Path, sizes: list[int], batch_size: int = 500,
                   modes: tuple[str, ...] = ("per_event", "batched")) -> pd.DataFrame:
    """F12: reconciliation throughput and correctness. Each queue is built once; every mode
    reconciles a byte-identical copy of the prepared server directory."""
    sync = cfg["default"]["sqlite"]["server_synchronous"]
    prof = _profiles()
    rows = []
    for n in sizes:
        base = root / f"f12_{n}"
        shutil.rmtree(base, ignore_errors=True)
        t0 = time.perf_counter()
        s = Server(base / "prepared", synchronous=sync)
        f = UploadFactory(s, cfg)
        ups, expect = sar_queue(f, n, seed=n)
        s.close()
        setup = time.perf_counter() - t0
        for mode in modes:
            d = base / mode
            shutil.copytree(base / "prepared", d)
            s = Server(d, synchronous=sync)
            t0 = time.perf_counter()
            if mode == "per_event":
                dec = [s.reconcile(u, 2_000_000, prof)["decision"] for u in ups]
            else:
                dec = [o["decision"] for i in range(0, len(ups), batch_size)
                       for o in s.reconcile_batch(ups[i:i + batch_size], 2_000_000, prof)]
            dt = time.perf_counter() - t0
            got = {k_: dec.count(k_) for k_ in ("ACCEPTED", "ALREADY_PROCESSED", "DISPUTED", "REJECTED")}
            got["fulfillments"] = s.db.execute("SELECT COUNT(*) FROM fulfillments").fetchone()[0]
            double = s.db.execute("SELECT COUNT(*) FROM (SELECT package_id FROM fulfillments GROUP BY package_id "
                                  "HAVING COUNT(*) > 1)").fetchone()[0]
            orphan = s.db.execute("SELECT COUNT(*) FROM fulfillments f LEFT JOIN handover_events e ON "
                                  "e.event_id=f.accepted_event_id WHERE e.status IS NOT 'ACCEPTED'").fetchone()[0]
            rows.append({"queued_events": n, "mode": mode, "batch_size": batch_size if mode == "batched" else 1,
                         "setup_s": setup, "seconds": dt, "events_per_s": n / dt, "ms_per_event": 1000 * dt / n,
                         **{f"got_{k_}": v for k_, v in got.items()}, **{f"expected_{k_}": v for k_, v in expect.items()},
                         "double_fulfillments": double, "fulfillments_without_accepted_event": orphan,
                         "correct": got == expect and double == 0 and orphan == 0,
                         "server_db_mb": sum(p.stat().st_size for p in d.glob("server.db*")) / 2**20, "synchronous": sync})
            s.close()
            shutil.rmtree(d, ignore_errors=True)
    return pd.DataFrame(rows)


def sar_batch_sweep(cfg: dict, root: Path, n: int, batch_sizes: list[int]) -> pd.DataFrame:
    """Throughput vs group-commit batch size on one prepared queue of ``n`` events."""
    sync = cfg["default"]["sqlite"]["server_synchronous"]
    prof = _profiles()
    base = root / f"f12b_{n}"
    shutil.rmtree(base, ignore_errors=True)
    s = Server(base / "prepared", synchronous=sync)
    ups, expect = sar_queue(UploadFactory(s, cfg), n, seed=7)
    s.close()
    rows = []
    for b in batch_sizes:
        d = base / f"b{b}"
        shutil.copytree(base / "prepared", d)
        s = Server(d, synchronous=sync)
        t0 = time.perf_counter()
        dec = [o["decision"] for i in range(0, n, b) for o in s.reconcile_batch(ups[i:i + b], 2_000_000, prof)]
        dt = time.perf_counter() - t0
        ok = dec.count("ACCEPTED") == expect["ACCEPTED"] and \
            s.db.execute("SELECT COUNT(*) FROM fulfillments").fetchone()[0] == expect["fulfillments"]
        rows.append({"queued_events": n, "batch_size": b, "seconds": dt, "events_per_s": n / dt, "correct": ok, "synchronous": sync})
        s.close()
        shutil.rmtree(d, ignore_errors=True)
    return pd.DataFrame(rows)


def sar_categories(cfg: dict, root: Path, n_per: int = 300) -> pd.DataFrame:
    """F13 / T09: latency and final state by reconciliation category."""
    d = root / "f13"
    shutil.rmtree(d, ignore_errors=True)
    s = Server(d, synchronous=cfg["default"]["sqlite"]["server_synchronous"])
    f = UploadFactory(s, cfg)
    prof = _profiles()
    rows = []

    def rec(cat, expected, out, pkg):
        rows.append({"category": cat, "expected": expected, "actual": out["decision"], "reason": out["reason"],
                     "latency_ms": out["latency_ms"], "fulfillments_for_package": s.fulfillment_count(pkg)})

    for _ in range(n_per):
        p = f.package()
        u = f.upload(p, p["t0"] + 3600)
        rec("valid", "ACCEPTED", s.reconcile(u, 2_000_000, prof), p["pkg"])
        rec("duplicate", "ALREADY_PROCESSED", s.reconcile(u, 2_000_000, prof), p["pkg"])
        u2 = f.upload(p, p["t0"] + 3700)
        rec("conflict", "DISPUTED", s.reconcile(u2, 2_000_000, prof), p["pkg"])
        q = f.package()
        rec("invalid_tampered", "REJECTED", s.reconcile(f.upload(q, q["t0"] + 3600, tamper=True), 2_000_000, prof), q["pkg"])
        r = f.package(revoked_at=1_000_000 + 1800)
        rec("revoked_during_outage", "DISPUTED", s.reconcile(f.upload(r, r["t0"] + 3600), 2_000_000, prof), r["pkg"])
    s.close()
    return pd.DataFrame(rows)


def _race_worker(args):
    db_dir, uploads, barrier_t = args
    s = Server(Path(db_dir), synchronous="FULL")
    prof = _profiles()
    while time.time() < barrier_t:
        time.sleep(0.002)
    out = [s.reconcile(u, 2_000_000, prof)["decision"] for u in uploads]
    s.close()
    return out


def sar_concurrency_race(cfg: dict, root: Path, packages: int = 100, procs: int = 4) -> dict:
    """Different SIDs for the same package submitted concurrently from several processes."""
    d = root / "race"
    shutil.rmtree(d, ignore_errors=True)
    s = Server(d, synchronous="FULL")
    f = UploadFactory(s, cfg)
    per_proc = [[] for _ in range(procs)]
    pkgs = []
    for _ in range(packages):
        p = f.package()
        pkgs.append(p["pkg"])
        for k in range(procs):
            per_proc[k].append(f.upload(p, p["t0"] + 3600 + k))
    s.close()
    start = time.time() + 2
    with ProcessPoolExecutor(max_workers=procs) as ex:
        res = list(ex.map(_race_worker, [(str(d), per_proc[k], start) for k in range(procs)]))
    s = Server(d)
    counts = [s.fulfillment_count(p) for p in pkgs]
    flat = [x for r in res for x in r]
    out = {"packages": packages, "processes": procs, "submissions": len(flat),
           "accepted": flat.count("ACCEPTED"), "disputed": flat.count("DISPUTED"),
           "packages_with_exactly_one_fulfillment": sum(c == 1 for c in counts),
           "packages_with_double_fulfillment": sum(c > 1 for c in counts)}
    s.close()
    return out


_CRASH_CHILD = r"""
import sys, pickle
from pathlib import Path
from offline_delivery.actors.server import Server
from offline_delivery.experiments.benchmarks import _profiles
s = Server(Path(sys.argv[1]), synchronous="FULL")
s.failpoint = "crash_after_event_insert"
up = pickle.loads(Path(sys.argv[2]).read_bytes())
s.reconcile(up, 2_000_000, _profiles())
"""

_BATCH_CRASH_CHILD = r"""
import sys, pickle
from pathlib import Path
from offline_delivery.actors.server import Server
from offline_delivery.experiments.benchmarks import _profiles
s = Server(Path(sys.argv[1]), synchronous="FULL")
ups = pickle.loads(Path(sys.argv[2]).read_bytes())
k = int(sys.argv[3])
inner, calls = s._commit_in_tx, [0]
def counted(*a):
    calls[0] += 1
    s.failpoint = "crash_after_event_insert" if calls[0] == k else None
    return inner(*a)
s._commit_in_tx = counted
s.reconcile_batch(ups, 2_000_000, _profiles())
"""


def sar_batch_crash_restart(cfg: dict, root: Path, trials: int = 10, batch: int = 50) -> dict:
    """Kill the server inside a group-commit batch after k events were written (k varies);
    after restart NO event of that batch may be visible (atomic batch), and re-submitting the
    batch must fulfil every package exactly once."""
    import pickle
    d = root / "batch_crash"
    shutil.rmtree(d, ignore_errors=True)
    s = Server(d, synchronous="FULL")
    f = UploadFactory(s, cfg)
    batches = []
    for _ in range(trials):
        ps = [f.package() for _ in range(batch)]
        batches.append(([p["pkg"] for p in ps], [f.upload(p, p["t0"] + 3600) for p in ps]))
    s.close()
    env_ = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    crashed = atomic = exactly_once = 0
    rng = np.random.default_rng(3)
    for pkgs, ups in batches:
        upf = d / "ups.pkl"
        upf.write_bytes(pickle.dumps(ups))
        k = int(rng.integers(1, batch + 1))
        rc = subprocess.run([sys.executable, "-c", _BATCH_CRASH_CHILD, str(d), str(upf), str(k)], env=env_).returncode
        crashed += rc == 17
        s = Server(d, synchronous="FULL")
        q = ",".join("?" * len(pkgs))
        visible = s.db.execute(f"SELECT COUNT(*) FROM handover_events WHERE package_id IN ({q})", pkgs).fetchone()[0]
        atomic += visible == 0
        out = s.reconcile_batch(ups, 2_000_001, _profiles())
        again = s.reconcile_batch(ups, 2_000_002, _profiles())
        exactly_once += (all(o["decision"] == "ACCEPTED" for o in out) and all(o["decision"] == "ALREADY_PROCESSED" for o in again)
                         and all(s.fulfillment_count(p) == 1 for p in pkgs))
        s.close()
    return {"trials": trials, "batch_size": batch, "process_crashes_observed": crashed,
            "no_partial_batch_visible": atomic, "recovered_exactly_once": exactly_once}


def sar_crash_restart(cfg: dict, root: Path, trials: int = 20) -> dict:
    """Kill the server process between the event insert and the fulfillment insert inside
    the SAR transaction; after restart the retry must yield exactly one fulfillment."""
    import pickle
    d = root / "crash"
    shutil.rmtree(d, ignore_errors=True)
    s = Server(d, synchronous="FULL")
    f = UploadFactory(s, cfg)
    items = []
    for _ in range(trials):
        p = f.package()
        items.append((p["pkg"], f.upload(p, p["t0"] + 3600)))
    s.close()
    ok, crashed = 0, 0
    env_ = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    for pkg, up in items:
        upf = d / "up.pkl"
        upf.write_bytes(pickle.dumps(up))
        rc = subprocess.run([sys.executable, "-c", _CRASH_CHILD, str(d), str(upf)], env=env_).returncode
        crashed += rc == 17
        s = Server(d, synchronous="FULL")  # restart
        before = s.fulfillment_count(pkg)
        ev = s.db.execute("SELECT COUNT(*) FROM handover_events WHERE package_id=?", (pkg,)).fetchone()[0]
        r1 = s.reconcile(up, 2_000_001, _profiles())
        r2 = s.reconcile(up, 2_000_002, _profiles())
        ok += (before == 0 and ev == 0 and r1["decision"] == "ACCEPTED" and r2["decision"] == "ALREADY_PROCESSED"
               and s.fulfillment_count(pkg) == 1)
        s.close()
    return {"trials": trials, "process_crashes_observed": crashed, "recovered_exactly_once": ok}


# ------------------------------------------------------------------ F14 storage
def queue_storage(cfg: dict, root: Path, checkpoints: list[int]) -> pd.DataFrame:
    w = World(root / "f14", "PROPOSED", cfg, QrSettings.from_cfg(cfg["qr"], "bypass"))
    g = Generator(cfg, 777, prefix="Q")
    rows, done = [], 0
    courier = None
    for target in sorted(checkpoints):
        while done < target:
            c = g.family_case("S15")
            if courier is None:
                courier = c["courier_id"]
            c["courier_id"] = courier
            _run_no_upload(w, c)
            done += 1
        bob = w._bobs[courier] if courier else None
        if bob is not None:
            bob.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        size = bob.queue_bytes() if bob else 0
        pend = bob.db.execute("SELECT COUNT(*), COALESCE(SUM(LENGTH(bundle_cbor)),0) FROM pending_records").fetchone() if bob else (0, 0)
        rows.append({"pending_handovers": pend[0], "bob_db_mb": size / 2**20, "payload_mb": pend[1] / 2**20})
    w.close()
    return pd.DataFrame(rows)


def _run_no_upload(w: World, c: dict):
    """Offline phase only (no reconnect), so the courier queue grows."""
    c = dict(c, duplicate_uploads=0)
    return w.run_case(c)


# ------------------------------------------------------------------ stage driver
def run_sar_benchmarks(stage: str, cfg: dict, log=print) -> dict:
    """Stage v2: only the reconciliation benchmarks (the v0.2 changes touch FARE and SAR only;
    component/concurrency/QR/storage benchmarks are unaffected and stay at their v0.1 runs)."""
    import json
    plan = cfg["experiment_plan"]
    raw = ROOT / "results" / "raw" / stage
    raw.mkdir(parents=True, exist_ok=True)
    root = ROOT / cfg["default"]["runtime_dir"] / stage / "bench"
    t = time.time()
    sar_throughput(cfg, root, plan["sar_queue_sizes"], plan.get("sar_batch_size", 500)).to_csv(
        raw / "bench_f12_sar_throughput.csv", index=False)
    log(f"[{stage}] SAR throughput done {time.time() - t:.0f}s")
    bs = plan["sar_batch_sweep"]
    sar_batch_sweep(cfg, root, bs["queued_events"], bs["batch_sizes"]).to_csv(raw / "bench_f12b_sar_batch_sweep.csv", index=False)
    log(f"[{stage}] SAR batch sweep done {time.time() - t:.0f}s")
    sar_categories(cfg, root, 300).to_csv(raw / "bench_f13_sar_categories.csv", index=False)
    race = sar_concurrency_race(cfg, root, 200, 4)
    crash = sar_crash_restart(cfg, root, 25)
    bcrash = sar_batch_crash_restart(cfg, root, 20)
    (raw / "bench_sar_race_crash.json").write_text(json.dumps({"race": race, "crash": crash, "batch_crash": bcrash}, indent=2))
    log(f"[{stage}] SAR correctness: race={race} crash={crash} batch_crash={bcrash} ({time.time() - t:.0f}s)")
    return {"race": race, "crash": crash, "batch_crash": bcrash, "seconds": time.time() - t}


def run_benchmarks(stage: str, cfg: dict, log=print) -> dict:
    import json
    plan = cfg["experiment_plan"]
    small = stage in ("debug", "pilot")
    raw = ROOT / "results" / "raw" / stage
    raw.mkdir(parents=True, exist_ok=True)
    root = ROOT / cfg["default"]["runtime_dir"] / stage / "bench"
    t = time.time()
    component_latency(cfg, root, 300 if small else 2000).to_csv(raw / "bench_f09_components.csv", index=False)
    log(f"[{stage}] F09 done {time.time() - t:.0f}s")
    concurrency(cfg, root, plan["concurrency_levels"], 10 if small else plan["concurrency_sessions_per_worker"]).to_csv(
        raw / "bench_f10_concurrency.csv", index=False)
    log(f"[{stage}] F10 done {time.time() - t:.0f}s")
    sizes = [s for s in plan["sar_queue_sizes"] if s <= (1000 if small else 10**9)]
    sar_throughput(cfg, root, sizes, plan.get("sar_batch_size", 500)).to_csv(raw / "bench_f12_sar_throughput.csv", index=False)
    log(f"[{stage}] F12 done {time.time() - t:.0f}s")
    if plan.get("sar_batch_sweep"):
        bs = plan["sar_batch_sweep"]
        sar_batch_sweep(cfg, root, 1000 if small else bs["queued_events"], bs["batch_sizes"]).to_csv(
            raw / "bench_f12b_sar_batch_sweep.csv", index=False)
        log(f"[{stage}] F12 batch sweep done {time.time() - t:.0f}s")
    sar_categories(cfg, root, 50 if small else 300).to_csv(raw / "bench_f13_sar_categories.csv", index=False)
    race = sar_concurrency_race(cfg, root, 50 if small else 200, 4)
    crash = sar_crash_restart(cfg, root, 5 if small else 25)
    bcrash = sar_batch_crash_restart(cfg, root, 3 if small else 20)
    (raw / "bench_sar_race_crash.json").write_text(json.dumps({"race": race, "crash": crash, "batch_crash": bcrash}, indent=2))
    log(f"[{stage}] SAR correctness: race={race} crash={crash} batch_crash={bcrash}")
    st = [s for s in plan["storage_pending_sizes"] if s <= (500 if small else 10**9)]
    queue_storage(cfg, root, st).to_csv(raw / "bench_f14_storage.csv", index=False)
    log(f"[{stage}] F14 done {time.time() - t:.0f}s")
    qr_payload_sweep(cfg, reps=5 if small else 15).to_csv(raw / "bench_qf01_payload.csv", index=False)
    qr_degradation(cfg, 400).to_csv(raw / "bench_qf02_degradation.csv", index=False)
    qr_ecc(cfg, trials=5 if small else 15).to_csv(raw / "bench_qf03_ecc.csv", index=False)
    log(f"[{stage}] QR benchmarks done {time.time() - t:.0f}s")
    return {"race": race, "crash": crash, "seconds": time.time() - t}
