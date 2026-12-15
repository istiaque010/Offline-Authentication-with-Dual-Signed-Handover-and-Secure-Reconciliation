"""Stage ``v7a``: incremental value of the dual-signed handover (docs/plans/STUDY3_*.md).

Handovers run once with the real actors under the frozen v0.4 policy. Each arm then derives its evidence from
the SAME recorded session, so authentication, session binding, authorization and reconciliation are identical
and only the signature set differs:
  D  recipient and courier sign the session-bound statement (the design as specified)
  R  recipient only, same statement
  C  courier only, same statement
  U  reference outside the primary family: B3's receipt, which has no session binding
Attacks are submitted to a copy of the same server database per arm and upload condition.
"""
from __future__ import annotations

import json
import shutil
import statistics as pystats
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

from ..actors.runner import World
from ..actors.server import Server
from ..config import ROOT
from ..constants import DOMAIN_AUTH, DOMAIN_UPLOAD
from ..crypto.canonical import decode_canonical, encode_canonical
from ..crypto.hashing import sha256
from ..crypto.keys import KeyPair
from ..crypto.signatures import sign_bytes
from ..protocol import aoap, dshr
from ..protocol.messages import seal
from ..transport.offline_channel import QrSettings
from .attribution_v7a import attribute
from .runner import _fare_cfg
from .v6 import handover_cases, system_specs

ARMS = ("D", "R", "C", "U")
NOT_APPLICABLE = {"S1": {"C"}, "S2": {"R", "U"}}   # the arm's record has no such signature to substitute


def token(pk: bytes) -> bytes:
    return sha256(b"v7a-session-credential" + pk)


def arm_profile(prof: dict, arm: str) -> dict:
    p = dict(prof)
    if arm == "R":
        p["record_signers"] = "recipient"
    elif arm == "C":
        p["record_signers"] = "courier"
    elif arm == "U":
        p["receipt"] = "signed"
    return {p["name"]: p}


def record_for(arm: str, stmt: dict, t_i: int, sig_da, sig_db, receipt) -> dict:
    if arm == "D":
        return {"t_i": t_i, "stmt": stmt, "sig_da": sig_da, "sig_db": sig_db}
    if arm == "R":
        return {"t_i": t_i, "stmt": stmt, "sig_da": sig_da}
    if arm == "C":
        return {"t_i": t_i, "stmt": stmt, "sig_db": sig_db}
    return {"t_i": t_i, "sig_a": receipt}


class Keys:
    def __init__(self, w: World, c: dict):
        akeys = w.root / "alice" / c["customer_id"] / "keys"
        self.a = KeyPair.load(akeys / "ska.key")
        self.uv = KeyPair.load(akeys / "ska_uv.key")
        self.b = w._bobs[c["courier_id"]].key


def pending_body(w: World, c: dict) -> dict | None:
    row = w._bobs[c["courier_id"]].db.execute("SELECT bundle_cbor FROM pending_records WHERE package_id=?",
                                              (c["package_id"],)).fetchone()
    return decode_canonical(decode_canonical(row[0])["b"]) if row else None


def new_session(body: dict, k: Keys, t: int) -> tuple[dict, bytes, bytes, str]:
    """A further genuine authentication by the recipient for the same package."""
    ch0 = body["challenge"]
    ch = aoap.new_challenge(ch0["order_id"], ch0["package_id"], ch0["pk_b"], t, ch0["policy_req"])
    return ch, aoap.sign_challenge(k.a, ch), aoap.sign_challenge_uv(k.uv, ch), body["level"]


def statement_for(body: dict, t_i: int, pk_a: bytes) -> dict:
    ch = body["challenge"]
    h = dshr.transcript_hash(body["oac"]["b"], ch, body["sig_a"], body.get("sig_uv"), body["level"])
    return dshr.statement(ch["order_id"], ch["package_id"], ch["sid"], h, t_i, pk_a, body["courier_pk"])


def receipt_for(body: dict, t_i: int, key: KeyPair) -> bytes:
    ch = body["challenge"]
    return dshr.sign_receipt(key, dshr.receipt_body(ch["order_id"], ch["package_id"], t_i, key.public_bytes, body["courier_pk"]))


def _uploads(attack: str, c: dict, w: World, body: dict | None, y: dict | None, yb: dict | None,
             forger: KeyPair, other: KeyPair) -> dict[str, dict]:
    """Evidence per arm for one attack instance. A value is a dict with the body and the key that seals it."""
    k = Keys(w, c)
    out: dict[str, dict] = {}
    if attack == "P3":     # recipient alone fabricates: no courier session exists
        oac = w._v7_oac
        pk_a, pk_b = k.a.public_bytes, k.b.public_bytes
        t_i = c["t_decision"]
        ch = aoap.new_challenge(c["order_id"], c["package_id"], pk_b, t_i - 30, "UV")
        base = {"system": w.profile["name"], "courier_pk": pk_b, "oac": oac, "status": None, "challenge": ch,
                "sig_a": aoap.sign_challenge(k.a, ch), "sig_uv": aoap.sign_challenge_uv(k.uv, ch), "level": "STEP_UP"}
        st = statement_for(base, t_i, pk_a)
        for arm in ARMS:
            rec = record_for(arm, st, t_i, dshr.sign_statement(k.a, st), dshr.sign_statement(k.a, st), receipt_for(base, t_i, k.a))
            out[arm] = {"body": dict(base, record=rec), "seal": k.a}
        return out
    t_i = body["record"]["t_i"]
    st = body["record"]["stmt"]
    acked = body["record"].get("sig_da") is not None
    da = body["record"].get("sig_da")
    db = dshr.sign_statement(k.b, st)
    rc = receipt_for(body, t_i, k.a) if acked else None
    for arm in ARMS:
        if arm in NOT_APPLICABLE.get(attack, ()):
            continue
        b = dict(body)
        key = k.b
        rec = record_for(arm, st, t_i, da, db, rc)
        if attack == "X1":      # acknowledgment from S1 attached to a second authenticated session S2
            ch2, sa2, su2, lvl = new_session(body, k, t_i - 10)
            b.update(challenge=ch2, sig_a=sa2, sig_uv=su2, level=lvl)
            st2 = statement_for(b, t_i, k.a.public_bytes)
            rec = record_for(arm, st2, t_i, da, dshr.sign_statement(k.b, st2), rc)
        elif attack == "X2":    # evidence of package X placed on package Y (authenticated, no acknowledgment)
            b = dict(yb)
            sty = yb["record"]["stmt"]
            rec = record_for(arm, st, t_i, da, db, rc)
            if arm == "C":      # the courier can simply sign Y's statement
                rec = record_for(arm, sty, yb["record"]["t_i"], None, dshr.sign_statement(k.b, sty), None)
        elif attack == "S1":
            rec = record_for(arm, st, t_i, dshr.sign_statement(forger, st), db, receipt_for(body, t_i, forger))
        elif attack == "S2":
            rec = record_for(arm, st, t_i, da, dshr.sign_statement(other, st), rc)
        elif attack == "S3":    # a signature from another domain presented as the acknowledgment
            wrong = sign_bytes(k.b, DOMAIN_AUTH, dshr.statement_digest(st))
            rec = record_for(arm, st, t_i, body["sig_a"], wrong, body["sig_a"])
        elif attack == "S4":    # another party submits a real acknowledgment without the assigned courier's key
            rec = record_for(arm, st, t_i, da, None, rc)
            b["courier_pk"] = other.public_bytes
            key = other
        elif attack == "S5":
            st5 = dict(st, t_i=t_i - 3600)
            rec = record_for(arm, st5, t_i - 3600, da, dshr.sign_statement(k.b, st5), rc)
        b["record"] = rec
        out[arm] = {"body": b, "seal": key}
    return out


def _channel_body(attack: str, u: dict, assigned: bytes) -> dict:
    """Under the channel condition the submitter names the assigned courier using the stolen credential."""
    return dict(u["body"], courier_pk=assigned)


def _job(args):
    cfg, attack, seed, n, conditions, root, plan = args
    root = Path(root)
    shutil.rmtree(root, ignore_errors=True)
    spec = system_specs(cfg)[plan["frozen_policy"]]
    w = World(root, spec["system"], cfg, QrSettings.from_cfg(cfg["qr"], "bypass"), b3_max_age_s=spec.get("b3_age"),
              fare_override=_fare_cfg(cfg, spec.get("prop")), policy_max_age_s=spec.get("policy_age"))
    forger, other = KeyPair.generate(), None
    w.bob("V7-OTHER-COURIER")
    other = w._bobs["V7-OTHER-COURIER"].key
    rng = np.random.default_rng(seed)
    pairs = attack == "X2"
    cases = handover_cases(cfg, seed, n * (2 if pairs else 1))
    instances, rows = [], []
    for i in range(n):
        c = dict(cases[i * 2 if pairs else i], duplicate_uploads=0)
        y = yb = None
        withhold = attack in ("X4", "S1", "S3", "F1")
        if attack in ("P1", "P2"):
            lo, hi = plan["backdate_within_s"] if attack == "P1" else plan["backdate_beyond_s"]
            g = int(rng.integers(lo, hi + 1))
            c.update(t_status=c["t_decision"] - g - 900, revocation_at=c["t_decision"] - g, revocation_reason="cancel",
                     clock_skew_s=-(g + 1))
        if attack == "F3":
            c.update(clock_skew_s=int(rng.integers(-60, 61)))
        r = {"attack": attack, "case_id": c["case_id"], "package_id": c["package_id"]}
        if attack == "P3":
            w._v7_oac = w.provision_case(c)["oac"]
            r.update(applicable=True)
            ups = _uploads(attack, c, w, None, None, None, forger, other)
        else:
            rx = w.run_case(dict(c, alice_withholds_ack=withhold))
            r["applicable"] = rx["decision"] == "AUTHORIZED"
            if not r["applicable"]:
                rows.append(dict(r, excluded=True))
                continue
            body = pending_body(w, c)
            if pairs:
                y = dict(cases[i * 2 + 1], courier_id=c["courier_id"], duplicate_uploads=0, alice_withholds_ack=True)
                ry = w.run_case(y)
                yb = pending_body(w, y)
                if ry["decision"] != "AUTHORIZED":
                    rows.append(dict(r, applicable=False, excluded=True))
                    continue
                r["package_id"] = y["package_id"]
            ups = _uploads(attack, c, w, body, y, yb, forger, other)
        instances.append((r, c, ups, w._bobs[c["courier_id"]].key.public_bytes))
    t_reconnect = {r["case_id"]: c["t_reconnect"] for r, c, _, _ in instances}
    profile = w.profile
    w.close()
    for cond in conditions:
        for arm in ARMS:
            d = root / f"srv_{cond}_{arm}"
            shutil.copytree(root / "server", d)
            s = Server(d, synchronous="NORMAL")
            s.upload_auth = "channel" if cond == "U-T" else "seal"
            prof = arm_profile(profile, arm)
            for r, c, ups, assigned in instances:
                if arm not in ups:
                    rows.append(dict(r, arm=arm, condition=cond, not_applicable=True))
                    continue
                u = ups[arm]
                if cond == "U-T":
                    s.upload_tokens = {assigned: token(assigned)}
                    b = _channel_body(attack, u, assigned)
                    up = {"b": encode_canonical(b), "t": token(assigned)}
                else:
                    up = seal(u["seal"], DOMAIN_UPLOAD, u["body"])
                submissions = 2 if attack in ("X3", "F2") else 1
                out = None
                for j in range(submissions):
                    if attack == "F2" and j == 1:   # server process restart between the two submissions
                        s.close()
                        s = Server(d, synchronous="NORMAL")
                        s.upload_auth = "seal"
                    res = s.reconcile(up, t_reconnect[r["case_id"]], prof)
                    out = out or res
                actions = s.fulfillment_actions(r["package_id"])
                rows.append(dict(r, arm=arm, condition=cond, decision=out["decision"], reason=out["reason"],
                                 accepted=out["decision"] == "ACCEPTED" and actions >= 1, fulfillment_actions=actions,
                                 upload_bytes=len(up["b"]),
                                 stored_bytes=len(up["b"])))
            s.close()
            shutil.rmtree(d, ignore_errors=True)
    shutil.rmtree(root, ignore_errors=True)
    return rows


def _attribution_job(args):
    """Third-party view: only a portable record, optionally with its seal, and public keys."""
    cfg, seed, n, root, plan = args
    root = Path(root)
    shutil.rmtree(root, ignore_errors=True)
    spec = system_specs(cfg)[plan["frozen_policy"]]
    w = World(root, spec["system"], cfg, QrSettings.from_cfg(cfg["qr"], "bypass"), b3_max_age_s=spec.get("b3_age"),
              fare_override=_fare_cfg(cfg, spec.get("prop")), policy_max_age_s=spec.get("policy_age"))
    forger = KeyPair.generate()
    rows = []
    for i, c in enumerate(handover_cases(cfg, seed, 3 * n)):
        truth = ("honest", "recipient_fabricated", "courier_fabricated")[i % 3]
        c = dict(c, duplicate_uploads=0)
        if truth == "recipient_fabricated":
            w._v7_oac = w.provision_case(c)["oac"]
            ups = _uploads("P3", c, w, None, None, None, forger, None)
            sealed = False
            signed = {"recipient": True, "courier": False}
        else:
            rx = w.run_case(dict(c, alice_withholds_ack=truth == "courier_fabricated"))
            if rx["decision"] != "AUTHORIZED":
                continue
            body = pending_body(w, c)
            ups = _uploads("S1" if truth == "courier_fabricated" else "H0", c, w, body, None, None, forger, None)
            if truth == "courier_fabricated":   # the courier-only record simply carries the courier's signature
                ups["C"] = _uploads("X4", c, w, body, None, None, forger, None)["C"]
            sealed = True
            signed = {"recipient": truth == "honest", "courier": True}
        k = Keys(w, c)
        for arm, u in ups.items():
            view_seal = seal(k.b, DOMAIN_UPLOAD, u["body"]) if sealed else None
            for view, blob in (("record_only", None), ("record_plus_seal", view_seal)):
                who = attribute(u["body"], blob, k.a.public_bytes, k.b.public_bytes)
                rows.append({"truth": truth, "arm": arm, "view": view,
                             "false_recipient": who["recipient"] and not signed["recipient"],
                             "false_courier": who["courier"] and not signed["courier"],
                             "missed_recipient": signed["recipient"] and not who["recipient"],
                             "missed_courier": signed["courier"] and not who["courier"]})
    w.close()
    shutil.rmtree(root, ignore_errors=True)
    return rows


def overhead(cfg: dict, plan: dict) -> pd.DataFrame:
    """Signing and verification cost per arm on this PC; repeated in one process."""
    a, b = KeyPair.generate(), KeyPair.generate()
    st = dshr.statement("O", "P", bytes(16), bytes(32), 1, a.public_bytes, b.public_bytes)
    da, db = dshr.sign_statement(a, st), dshr.sign_statement(b, st)
    rows = []
    sign = {"D": lambda: (dshr.sign_statement(a, st), dshr.sign_statement(b, st)),
            "R": lambda: dshr.sign_statement(a, st), "C": lambda: dshr.sign_statement(b, st)}
    rec = {"stmt": st, "sig_da": da, "sig_db": db}
    verify = {"D": lambda: dshr.verify_dshr(rec), "R": lambda: dshr.verify_dshr(rec, "recipient"),
              "C": lambda: dshr.verify_dshr(rec, "courier")}
    for rep in range(plan["overhead"]["repetitions"]):
        for arm in ("D", "R", "C"):
            for op, fn in (("sign_ms", sign[arm]), ("verify_ms", verify[arm])):
                ts = []
                for _ in range(plan["overhead"]["reps_per_operation"]):
                    t0 = time.perf_counter_ns()
                    fn()
                    ts.append((time.perf_counter_ns() - t0) / 1e6)
                rows.append({"repetition": rep, "arm": arm, "operation": op, "median_ms": pystats.median(ts)})
    return pd.DataFrame(rows)


def run(cfg: dict, study: dict, mode: str, log=print, workers: int = 12) -> None:
    plan = study["v7a"]
    n, base = plan["instances"][mode], plan["seed_base"][mode]
    stage = "v7a" if mode == "evaluation" else "v7a_dev"
    raw = ROOT / "results" / "raw" / stage
    raw.mkdir(parents=True, exist_ok=True)
    rt = ROOT / cfg["default"]["runtime_dir"] / stage
    t0 = time.time()
    attacks = list(dict.fromkeys(plan["attacks_sealed"] + plan["attacks_channel"]))
    seeds = {a: base + i for i, a in enumerate(attacks)}
    jobs = [(cfg, a, seeds[a], n,
             [x for x, lst in (("U-S", plan["attacks_sealed"]), ("U-T", plan["attacks_channel"])) if a in lst],
             str(rt / a), plan) for a in attacks]
    with ProcessPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(_job, jobs))
    pd.DataFrame([r for rr in res for r in rr]).to_csv(raw / "attacks.csv", index=False)
    log(f"[{stage}] attacks done in {time.time() - t0:.0f}s")
    attr_seed = base + 50
    per = plan["attribution_cases"][mode]
    with ProcessPoolExecutor(max_workers=workers) as ex:
        chunks = list(ex.map(_attribution_job, [(cfg, attr_seed, per, str(rt / "attribution"), plan)]))
    pd.DataFrame(chunks[0]).to_csv(raw / "attribution.csv", index=False)
    overhead(cfg, plan).to_csv(raw / "overhead.csv", index=False)
    (raw / "seeds.json").write_text(json.dumps({"attacks": seeds, "attribution": attr_seed}, indent=2))
    log(f"[{stage}] complete in {time.time() - t0:.0f}s")
