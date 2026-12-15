"""Server actor: issuer, authoritative state, and SAR (Algorithm 2).

Only this actor opens server.db and the server private key. Alice and Bob receive
explicitly provisioned signed objects; they never query this database.
"""
from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Any

from ..constants import DOMAIN_UPLOAD, Reason, SarDecision
from ..crypto.canonical import CanonicalEncodingError, decode_canonical
from ..crypto.hashing import sha256
from ..crypto.keys import KeyPair
from ..protocol import aoap, dshr
from ..protocol.messages import ProtocolError, open_sealed
from ..protocol.oac import build_oac, open_oac, sign_oac
from ..protocol.policy import open_status, policy_body, sign_assignment, sign_policy, sign_status
from ..storage.repositories import Tx, connect


class Server:
    def __init__(self, home: Path, synchronous: str = "NORMAL"):
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        kp = self.home / "server_ed25519.key"
        if not kp.exists():
            KeyPair.generate().save(kp)
        self.key = KeyPair.load(kp)
        self.db_path = self.home / "server.db"
        self.db = connect(self.db_path, "server", synchronous=synchronous)
        self.policy_cache: dict[tuple[str, int], tuple[dict, dict]] = {}
        self.failpoint: str | None = None  # crash-injection hook for tests
        # reconciliation baselines for stage v6 (DECISIONS D-48); "full" is SAR as specified
        self.sar_mode: str = "full"
        # stage v7a secondary threat model: "channel" accepts an upload on a session credential with no
        # record-level courier key check. "seal" is the design as specified.
        self.upload_auth: str = "seal"
        self.upload_tokens: dict[bytes, bytes] = {}

    @property
    def public_key(self) -> bytes:
        return self.key.public_bytes

    def close(self) -> None:
        self.db.close()

    # ------------------------------------------------------------ provisioning
    def register_customer(self, customer_id: str, pk: bytes, uv_pk: bytes | None, device_class: str, t: int) -> None:
        self.db.execute("INSERT INTO customers VALUES(?,?,?,?,?,?)", (customer_id, pk, uv_pk, device_class, "ACTIVE", t))

    def register_courier(self, courier_id: str, pk: bytes) -> None:
        self.db.execute("INSERT OR IGNORE INTO couriers VALUES(?,?,?)", (courier_id, pk, "ACTIVE"))

    def create_order(self, order_id: str, package_id: str, customer_id: str, value_krw: int, t: int) -> None:
        with Tx(self.db):
            self.db.execute("INSERT INTO orders VALUES(?,?,?,?,?,?)", (order_id, customer_id, 1, value_krw, "PAID", t))
            self.db.execute("INSERT INTO packages VALUES(?,?,?,?)", (package_id, order_id, value_krw, "OUT_FOR_DELIVERY"))

    def publish_policy(self, fare_cfg: dict, policy_id: str, version: int, max_status_age_s: int | None = None):
        key = (policy_id, version)
        if key in self.policy_cache:
            return self.policy_cache[key]
        body = policy_body(fare_cfg, policy_id, version, max_status_age_s)
        blob = sign_policy(self.key, body)
        self.db.execute("INSERT OR REPLACE INTO policies VALUES(?,?,?,?)", (policy_id, version, blob["b"], blob["s"]))
        self.policy_cache[key] = (body, blob)
        return body, blob

    def assign(self, assignment_id: str, order_id: str, package_id: str, courier_id: str, t: int, valid_until: int) -> dict:
        courier_pk = self.db.execute("SELECT public_key FROM couriers WHERE courier_id=?", (courier_id,)).fetchone()[0]
        cust = self.db.execute("SELECT c.public_key, c.uv_public_key FROM orders o JOIN customers c "
                               "ON o.customer_id=c.customer_id WHERE o.order_id=?", (order_id,)).fetchone()
        blob = sign_assignment(self.key, {"assignment_id": assignment_id, "order_id": order_id, "package_id": package_id,
                                          "courier_pk": courier_pk, "recipient_pk": cust[0], "recipient_uv_pk": cust[1],
                                          "issued_at": t, "valid_until": valid_until})
        self.db.execute("INSERT INTO assignments VALUES(?,?,?,?,?,?,?,?)",
                        (assignment_id, order_id, package_id, courier_id, t, valid_until, blob["b"], blob["s"]))
        return blob

    def add_revocation(self, revocation_id: str, subject_type: str, subject_id: str, effective_at: int, reason: str) -> None:
        self.db.execute("INSERT INTO revocations VALUES(?,?,?,?,?)", (revocation_id, subject_type, subject_id, effective_at, reason))

    def _revocation_effective(self, package_id: str, upto: int) -> tuple[int, str] | None:
        row = self.db.execute(
            "SELECT MIN(r.effective_at), r.reason FROM revocations r, packages p, orders o "
            "WHERE p.package_id=? AND o.order_id=p.order_id AND r.effective_at<=? AND ("
            "(r.subject_type='order' AND r.subject_id=o.order_id) OR "
            "(r.subject_type='customer' AND r.subject_id=o.customer_id) OR "
            "(r.subject_type='assignment' AND r.subject_id=p.package_id))", (package_id, upto)).fetchone()
        return (row[0], row[1]) if row and row[0] is not None else None

    def snapshot(self, package_id: str, t_status: int) -> dict:
        """Signed status snapshot reflecting authoritative revocations effective by t_status."""
        order_id = self.db.execute("SELECT order_id FROM packages WHERE package_id=?", (package_id,)).fetchone()[0]
        status = "REVOKED" if self._revocation_effective(package_id, t_status) else "ACTIVE"
        seq = (self.db.execute("SELECT MAX(seq) FROM status_snapshots WHERE package_id=?", (package_id,)).fetchone()[0] or 0) + 1
        sid = f"SNAP-{package_id}-{seq}"
        blob = sign_status(self.key, sid, order_id, package_id, status, seq, t_status)
        self.db.execute("INSERT INTO status_snapshots VALUES(?,?,?,?,?,?,?)", (sid, package_id, status, seq, t_status, blob["b"], blob["s"]))
        return blob

    def issue_oac(self, oac_id: str, order_id: str, t: int, snapshot_blob: dict, policy: tuple[dict, dict]) -> dict:
        row = self.db.execute(
            "SELECT p.package_id, o.value_krw, c.public_key, c.uv_public_key, c.device_class, k.public_key, a.valid_until "
            "FROM orders o JOIN packages p ON p.order_id=o.order_id JOIN customers c ON c.customer_id=o.customer_id "
            "JOIN assignments a ON a.package_id=p.package_id JOIN couriers k ON k.courier_id=a.courier_id "
            "WHERE o.order_id=?", (order_id,)).fetchone()
        package_id, value, pk_a, pk_a_uv, device_class, pk_b, _ = row
        body_p, blob_p = policy
        snap = open_status(self.public_key, snapshot_blob)
        ref = {"policy_id": body_p["policy_id"], "version": body_p["version"], "hash": sha256(blob_p["b"])}
        t_until = t + body_p["oac_validity_s"]
        body = build_oac(oac_id, order_id, package_id, pk_a, pk_a_uv, pk_b, t, t_until, value, device_class, snap, ref)
        blob = sign_oac(self.key, body)
        self.db.execute("INSERT INTO oacs VALUES(?,?,?,?,?,?,?)", (oac_id, order_id, package_id, blob["b"], blob["s"], t, t_until))
        return blob

    # ------------------------------------------------------------ SAR
    def reconcile(self, upload: dict, now: int, profiles: dict) -> dict[str, Any]:
        t0 = time.perf_counter()
        try:
            bundle = self._authenticate_upload(upload)
            system = bundle.get("system")
            if system not in profiles:
                raise ProtocolError(Reason.SCHEMA_INVALID, "unknown system")
            eid, decision, reason, pkg, order = self._verify(bundle, profiles[system], now)
        except ProtocolError as exc:
            eid, decision, reason, pkg, order, system = ("raw:" + sha256(repr(upload).encode()).hex(),
                                                         SarDecision.REJECTED, exc.reason, "?", "?", "?")
        out = self._commit(eid, order, pkg, system, upload, decision, reason, now)
        out["latency_ms"] = (time.perf_counter() - t0) * 1000
        return out

    def _authenticate_upload(self, upload: Any) -> dict:
        if not isinstance(upload, dict) or "b" not in upload:
            raise ProtocolError(Reason.SCHEMA_INVALID, "upload malformed")
        try:
            claimed = decode_canonical(upload["b"])
        except CanonicalEncodingError as exc:
            raise ProtocolError(Reason.CBOR_INVALID) from exc
        pk = claimed.get("courier_pk") if isinstance(claimed, dict) else None
        row = self.db.execute("SELECT 1 FROM couriers WHERE public_key=? AND status='ACTIVE'", (pk,)).fetchone()
        if not row:
            raise ProtocolError(Reason.WRONG_COURIER, "unknown courier")
        if self.upload_auth == "channel":
            if upload.get("t") != self.upload_tokens.get(pk):
                raise ProtocolError(Reason.WRONG_COURIER, "bad session credential")
            return claimed
        return open_sealed(pk, DOMAIN_UPLOAD, upload, Reason.TRANSCRIPT_INVALID)

    def _verify(self, b: dict, prof: dict, now: int):
        oac = open_oac(self.public_key, b.get("oac"))
        row = self.db.execute("SELECT oac_cbor FROM oacs WHERE oac_id=?", (oac["oac_id"],)).fetchone()
        if not row or row[0] != b["oac"]["b"]:
            raise ProtocolError(Reason.UNKNOWN_OAC)
        order, pkg = oac["order_id"], oac["package_id"]
        courier = self.db.execute("SELECT k.public_key FROM assignments a JOIN couriers k ON a.courier_id=k.courier_id "
                                  "WHERE a.package_id=?", (pkg,)).fetchone()
        if not courier or courier[0] != b["courier_pk"] or oac["pk_b"] != b["courier_pk"]:
            raise ProtocolError(Reason.WRONG_COURIER)
        rec = b.get("record") or {}
        t_i = rec.get("t_i")
        if not isinstance(t_i, int) or t_i > now:
            raise ProtocolError(Reason.HANDOVER_TIME_SKEW, "handover time invalid")
        ch = b.get("challenge")
        if prof["holder_proof"]:
            if not isinstance(ch, dict) or ch.get("order_id") != order or ch.get("package_id") != pkg or ch.get("pk_b") != oac["pk_b"]:
                raise ProtocolError(Reason.TRANSCRIPT_INVALID, "challenge binding")
            if not aoap.verify_response(oac["pk_a"], ch, b.get("sig_a")):
                raise ProtocolError(Reason.TRANSCRIPT_INVALID, "recipient signature")
            if b.get("level") == "STEP_UP" and not aoap.verify_uv(oac.get("pk_a_uv"), ch, b.get("sig_uv")):
                raise ProtocolError(Reason.TRANSCRIPT_INVALID, "uv signature")
        if prof["receipt"] == "dshr":
            st = rec.get("stmt")
            if not isinstance(st, dict):
                raise ProtocolError(Reason.DSHR_INVALID, "no statement")
            signers = prof.get("record_signers", "both")  # other values: stage v7a signature-only arms
            if rec.get("sig_db" if signers == "courier" else "sig_da") is None:
                raise ProtocolError(Reason.HANDOVER_INCOMPLETE)
            h_auth = dshr.transcript_hash(b["oac"]["b"], ch, b["sig_a"], b.get("sig_uv"), b.get("level"))
            expect = dshr.statement(order, pkg, ch["sid"], h_auth, st.get("t_i"), oac["pk_a"], oac["pk_b"])
            if st != expect or st.get("t_i") != t_i:
                raise ProtocolError(Reason.DSHR_INVALID, "statement binding")
            if not dshr.verify_dshr(rec, signers):
                raise ProtocolError(Reason.DSHR_INVALID, "signature")
            eid = dshr.event_id(order, pkg, ch["sid"], oac["pk_b"])
        elif prof["receipt"] == "signed":
            body = dshr.receipt_body(order, pkg, t_i, oac["pk_a"], oac["pk_b"])
            if rec.get("sig_a") is None:
                raise ProtocolError(Reason.HANDOVER_INCOMPLETE)
            if not dshr.verify_receipt(oac["pk_a"], body, rec.get("sig_a")):
                raise ProtocolError(Reason.RECEIPT_INVALID)
            eid = dshr.event_id(order, pkg, ch["sid"], oac["pk_b"])
        else:  # basic, unsigned: content cannot be authenticated beyond the courier upload
            if rec.get("order_id") != order or rec.get("package_id") != pkg or not isinstance(rec.get("nonce"), bytes):
                raise ProtocolError(Reason.RECEIPT_INVALID)
            eid = dshr.event_id(order, pkg, ch["sid"] if prof["holder_proof"] else rec["nonce"], oac["pk_b"])
        # authoritative revocation adjudication (identical for all systems)
        if self.sar_mode in ("naive", "idempotent", "no_revocation"):
            return eid, SarDecision.ACCEPTED, Reason.OK, pkg, order
        t_status = oac["fresh"]["t_status"]
        if b.get("status") is not None:
            try:
                t_status = max(t_status, open_status(self.public_key, b["status"])["t_status"])
            except ProtocolError:
                pass
        rev = self._revocation_effective(pkg, now)
        if rev:
            eff = rev[0]
            if eff <= t_status:
                return eid, SarDecision.REJECTED, Reason.REVOKED_KNOWN_OFFLINE, pkg, order
            if self.sar_mode == "status_cutoff":  # stage v7b baseline: only revocations knowable offline count
                return eid, SarDecision.ACCEPTED, Reason.OK, pkg, order
            if eff <= t_i or self.sar_mode == "upload_time_revocation":  # baseline: revoked at upload -> dispute
                return eid, SarDecision.DISPUTED, Reason.REVOKED_DURING_OUTAGE, pkg, order
            return eid, SarDecision.ACCEPTED, Reason.REVOKED_AFTER_HANDOVER, pkg, order
        return eid, SarDecision.ACCEPTED, Reason.OK, pkg, order

    def reconcile_batch(self, uploads: list, now: int, profiles: dict) -> list[dict[str, Any]]:
        """Group commit (v0.2, DECISIONS D-31). Every upload is authenticated and verified
        exactly as in ``reconcile``; the resulting decisions are then applied in ONE
        ``BEGIN IMMEDIATE`` transaction with one SAVEPOINT per event. Idempotency, package
        uniqueness and conflict detection are unchanged because each event's commit step
        re-reads handover_events/fulfillments inside the transaction and therefore sees the
        earlier events of the same batch. A crash rolls back the whole batch; re-submitting
        it is safe because event_id is the primary key."""
        t0 = time.perf_counter()
        verified = []
        for upload in uploads:
            try:
                bundle = self._authenticate_upload(upload)
                system = bundle.get("system")
                if system not in profiles:
                    raise ProtocolError(Reason.SCHEMA_INVALID, "unknown system")
                eid, decision, reason, pkg, order = self._verify(bundle, profiles[system], now)
            except ProtocolError as exc:
                eid, decision, reason, pkg, order, system = ("raw:" + sha256(repr(upload).encode()).hex(),
                                                             SarDecision.REJECTED, exc.reason, "?", "?", "?")
            verified.append((eid, order, pkg, system, upload, decision, reason))
        out = []
        with Tx(self.db, immediate=True):
            for i, v in enumerate(verified):
                self.db.execute(f"SAVEPOINT ev{i}")
                try:
                    out.append(self._commit_in_tx(*v, now))
                except sqlite3.IntegrityError:
                    self.db.execute(f"ROLLBACK TO ev{i}")
                    out.append(self._commit_in_tx(*v, now))
                self.db.execute(f"RELEASE ev{i}")
        per = (time.perf_counter() - t0) * 1000 / max(1, len(uploads))
        for o in out:
            o["latency_ms"] = per
        return out

    def _commit(self, eid, order, pkg, system, upload, decision: SarDecision, reason: Reason, now: int) -> dict:
        try:
            with Tx(self.db, immediate=True):
                return self._commit_in_tx(eid, order, pkg, system, upload, decision, reason, now)
        except sqlite3.IntegrityError:
            # unique-constraint race lost to a concurrent transaction: re-evaluate idempotently
            return self._commit(eid, order, pkg, system, upload, SarDecision.ACCEPTED if decision == SarDecision.ACCEPTED
                                else decision, reason, now)

    def _commit_in_tx(self, eid, order, pkg, system, upload, decision: SarDecision, reason: Reason, now: int) -> dict:
        """Apply one SAR decision; caller holds the write transaction."""
        if self.sar_mode == "naive":  # baseline: no event deduplication
            eid = f"{eid}#{self.db.execute('SELECT COUNT(*) FROM handover_events').fetchone()[0]}"
        prev = self.db.execute("SELECT status, reason_code FROM handover_events WHERE event_id=?", (eid,)).fetchone()
        if prev:
            self.db.execute("INSERT INTO reconciliation_audit(event_id,package_id,decision,reason_code,evaluated_at,detail) "
                            "VALUES(?,?,?,?,?,?)", (eid, pkg, SarDecision.ALREADY_PROCESSED.value,
                                                    Reason.DUPLICATE_EVENT.value, now, prev[0]))
            return {"event_id": eid, "decision": SarDecision.ALREADY_PROCESSED.value,
                    "reason": Reason.DUPLICATE_EVENT.value, "original_decision": prev[0], "package_id": pkg}
        unique_pkg = self.sar_mode not in ("naive", "idempotent")  # baselines: no package-level uniqueness
        if decision == SarDecision.ACCEPTED and unique_pkg:
            other = self.db.execute("SELECT accepted_event_id FROM fulfillments WHERE package_id=?", (pkg,)).fetchone()
            if other:
                decision, reason = SarDecision.DISPUTED, Reason.CONFLICTING_FULFILLMENT
        if self.failpoint == "crash_before_event_insert":
            os._exit(17)
        self.db.execute("INSERT INTO handover_events VALUES(?,?,?,?,?,?,?,?,?)",
                        (eid, order, pkg, None, system, upload.get("b") if isinstance(upload, dict) else None,
                         decision.value, reason.value, now))
        if self.failpoint == "crash_after_event_insert":
            os._exit(17)  # simulated process crash mid-transaction
        if self.failpoint == "raise_after_event_insert":
            raise RuntimeError("injected failure")
        if decision == SarDecision.ACCEPTED:
            # baselines fulfil every ACCEPTED event (counted from handover_events); the fulfillments
            # table keeps its UNIQUE constraint, so only the first one is stored there
            self.db.execute("INSERT OR IGNORE INTO fulfillments VALUES(?,?,?,?)" if not unique_pkg else
                            "INSERT INTO fulfillments VALUES(?,?,?,?)", (pkg, order, eid, now))
            self.db.execute("UPDATE orders SET status='DELIVERED' WHERE order_id=?", (order,))
            self.db.execute("UPDATE packages SET status='DELIVERED' WHERE package_id=?", (pkg,))
        elif decision == SarDecision.DISPUTED:
            self.db.execute("UPDATE packages SET status='UNDER_REVIEW' WHERE package_id=? AND status!='DELIVERED'", (pkg,))
        self.db.execute("INSERT INTO reconciliation_audit(event_id,package_id,decision,reason_code,evaluated_at,detail) "
                        "VALUES(?,?,?,?,?,?)", (eid, pkg, decision.value, reason.value, now, system))
        if self.failpoint == "crash_before_commit":
            os._exit(17)
        return {"event_id": eid, "decision": decision.value, "reason": reason.value, "package_id": pkg}

    def fulfillment_count(self, package_id: str) -> int:
        return self.db.execute("SELECT COUNT(*) FROM fulfillments WHERE package_id=?", (package_id,)).fetchone()[0]

    def fulfillment_actions(self, package_id: str) -> int:
        """ACCEPTED events for a package: the fulfilments a reconciliation design actually performs
        (equals fulfillment_count under full SAR; can exceed 1 under the v6 baselines)."""
        return self.db.execute("SELECT COUNT(*) FROM handover_events WHERE package_id=? AND status='ACCEPTED'",
                               (package_id,)).fetchone()[0]

    def online_check(self, package_id: str, t: int) -> dict:
        """Online path (S01): Bob obtains a fresh signed snapshot at decision time."""
        return self.snapshot(package_id, t)
