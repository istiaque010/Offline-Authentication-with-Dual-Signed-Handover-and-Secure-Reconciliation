"""Bob: courier device actor. Runs mandatory checks, FARE (Algorithm 1), AOAP, DSHR
creation and the offline reconciliation queue. Knows only what was provisioned to him
before the outage plus what arrives through decoded QR images."""
from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from ..constants import DOMAIN_UPLOAD, Decision, FareLevel, HandoverState, Reason
from ..crypto.canonical import decode_canonical, encode_canonical
from ..crypto.hashing import sha256
from ..crypto.keys import KeyPair
from ..protocol import aoap, dshr, fare
from ..protocol.messages import ProtocolError, seal
from ..protocol.oac import open_oac
from ..protocol.policy import open_assignment, open_policy, open_status
from ..storage.repositories import connect
from ..transport.envelope import EnvelopeError
from ..transport.offline_channel import QrPort, QrSettings, Transfer


class Bob:
    role = "bob"

    def __init__(self, home: Path, qr: QrSettings, synchronous: str = "NORMAL"):
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        self.db = connect(self.home / "bob.db", "bob", synchronous=synchronous)
        self.port = QrPort(self.role, self.home, qr)
        self.server_pk: bytes | None = None
        self.policy: dict | None = None
        self.policy_blob: dict | None = None
        self.ctx: dict[str, Any] = {}

    # ------------------------------------------------------------ setup
    def enroll(self, courier_id: str) -> bytes:
        kp = self.home / "keys" / "skb.key"
        if not kp.exists():
            KeyPair.generate().save(kp)
        self.key = KeyPair.load(kp)
        self.db.execute("INSERT OR REPLACE INTO identity VALUES(?,?,?)", (courier_id, "keys/skb.key", self.key.public_bytes))
        return self.key.public_bytes

    @property
    def pk(self) -> bytes:
        return self.key.public_bytes

    def provision(self, server_pk: bytes, policy_blob: dict) -> None:
        self.server_pk = server_pk
        self.db.execute("INSERT OR REPLACE INTO trust VALUES('issuer',?)", (server_pk,))
        self.policy = open_policy(server_pk, policy_blob)
        self.policy_blob = policy_blob
        self.db.execute("INSERT OR REPLACE INTO policy VALUES(?,?,?,?)",
                        (self.policy["policy_id"], self.policy["version"], policy_blob["b"], policy_blob["s"]))

    def add_assignment(self, blob: dict) -> None:
        a = open_assignment(self.server_pk, blob)
        self.db.execute("INSERT OR REPLACE INTO assignments VALUES(?,?,?,?)", (a["package_id"], a["order_id"], blob["b"], blob["s"]))

    def update_status(self, blob: dict) -> str:
        """Accept a signed status snapshot unless it rolls back to an older sequence."""
        try:
            s = open_status(self.server_pk, blob)
        except ProtocolError as exc:
            return exc.reason.value
        row = self.db.execute("SELECT seq FROM status_cache WHERE package_id=?", (s["package_id"],)).fetchone()
        if row and s["seq"] <= row[0]:
            return Reason.STATUS_ROLLBACK.value
        self.db.execute("INSERT OR REPLACE INTO status_cache VALUES(?,?,?,?)", (s["package_id"], s["seq"], blob["b"], blob["s"]))
        return Reason.OK.value

    def drop_status(self, package_id: str) -> None:  # negative-test helper (missing status evidence)
        self.db.execute("DELETE FROM status_cache WHERE package_id=?", (package_id,))

    # ------------------------------------------------------------ Algorithm 1
    def _final(self, decision: Decision, reason: Reason, **extra) -> dict:
        if self.ctx.get("pre_decision") is None:  # failed before/inside mandatory checks
            self.ctx.update(pre_decision=decision.value, pre_reason=reason.value)
        self.ctx.update(decision=decision.value, reason=reason.value, **extra)
        return {"final": True, "decision": decision.value, "reason": reason.value, "trace": self.trace()}

    def trace(self) -> dict:
        keys = ("system", "package_id", "pre_decision", "pre_reason", "status_age_s", "value_krw", "device_class",
                "failed_attempts", "clock_unc_s", "has_uv", "risk", "level", "decision", "reason", "fare")
        return {k: self.ctx.get(k) for k in keys}

    def begin(self, system: dict, package_id: str, transfer: Transfer | None, clock: dict) -> dict:
        self.ctx = {"system": system["name"], "profile": system, "package_id": package_id, "level": FareLevel.NOT_EVALUATED.value,
                    "pre_decision": None, "pre_reason": None}
        mtype = "TOKEN" if system["credential"] == "bearer_token" else "OAC"
        if transfer is None:
            return self._final(Decision.DEFERRED, Reason.NO_RESPONSE)
        try:
            msg = self.port.receive(transfer, mtype)
            oac = open_oac(self.server_pk, msg.get("oac"))
        except EnvelopeError as exc:
            return self._final(Decision.REJECTED if exc.reason != Reason.QR_DECODE_FAILED else Decision.DEFERRED, exc.reason)
        except ProtocolError as exc:
            return self._final(Decision.REJECTED, exc.reason)
        self.ctx.update(oac=oac, oac_blob=msg["oac"], value_krw=oac["value_krw"], device_class=oac["device_class"],
                        has_uv=oac.get("pk_a_uv") is not None)
        pre = self._mandatory(system, package_id, oac, clock)
        if pre is not None:
            self.ctx.update(pre_decision=pre[0].value, pre_reason=pre[1].value)
            return self._final(*pre)
        self.ctx.update(pre_decision="PASS", pre_reason=Reason.OK.value)
        # freshness bound (system specific)
        age = self.ctx["status_age_s"]
        limit = {"none": None, "fixed": system.get("fixed_max_age_s"), "policy": self.policy["max_status_age_s"]}[system["status_age_limit"]]
        if limit is not None and age > limit:
            return self._final(Decision.DEFERRED, Reason.STATUS_TOO_OLD)
        if system["fare"] and not clock.get("online"):
            # FARE is the OFFLINE risk engine; with live server status (online path, S01)
            # mandatory checks + challenge-response suffice (DECISIONS D-11)
            failed = self._failed(package_id)
            res = fare.evaluate(fare.FareInputs(age, oac["value_krw"], oac["device_class"], failed, clock.get("uncertainty_s", 0),
                                                oac.get("pk_a_uv") is not None), self.policy)
            self.ctx.update(risk=res.risk, level=res.level.value, fare=res.as_dict(), failed_attempts=failed)
            if res.level == FareLevel.DEFER:
                return self._final(Decision.DEFERRED, Reason.FARE_HIGH_RISK)
            if res.level == FareLevel.STEP_UP and not (system["step_up"] and oac.get("pk_a_uv") is not None):
                return self._final(Decision.DEFERRED, Reason.STEP_UP_UNAVAILABLE)
        else:
            self.ctx["level"] = FareLevel.STANDARD.value
        if not system["holder_proof"]:
            return self._final(Decision.AUTHORIZED, Reason.OK)
        return {"final": False, "next": "challenge", "trace": self.trace()}

    def _mandatory(self, system: dict, package_id: str, oac: dict, clock: dict):
        row = self.db.execute("SELECT blob_b, blob_s FROM assignments WHERE package_id=?", (package_id,)).fetchone()
        if not row:
            return Decision.REJECTED, Reason.NOT_ASSIGNED
        asg = open_assignment(self.server_pk, {"b": row[0], "s": row[1]})
        self.ctx["assignment"] = asg
        if oac["package_id"] != package_id:
            return Decision.REJECTED, Reason.PACKAGE_MISMATCH
        if oac["order_id"] != asg["order_id"]:
            return Decision.REJECTED, Reason.ORDER_MISMATCH
        if oac["pk_b"] != self.pk or asg["courier_pk"] != self.pk:
            return Decision.REJECTED, Reason.WRONG_COURIER
        if system["checks_recipient_key"] and oac["pk_a"] != asg["recipient_pk"]:
            return Decision.REJECTED, Reason.RECIPIENT_MISMATCH
        if oac["perm"] not in self.policy["allowed_operations"]:
            return Decision.REJECTED, Reason.PERMISSION_DENIED
        if system["checks_policy_binding"]:
            ref = oac["policy"]
            if (ref.get("policy_id"), ref.get("version"), ref.get("hash")) != (
                    self.policy["policy_id"], self.policy["version"], sha256(self.policy_blob["b"])):
                return Decision.REJECTED, Reason.POLICY_MISMATCH
        # time: without trusted time no expiry/freshness decision is possible -> defer
        now = clock.get("value")
        if not clock.get("trusted") or now is None:
            return Decision.DEFERRED, Reason.TRUSTED_TIME_UNAVAILABLE
        skew = self.policy["max_clock_skew_s"]
        self.ctx["clock_unc_s"] = clock.get("uncertainty_s", 0)
        if now > oac["t_until"]:
            return Decision.REJECTED, Reason.CREDENTIAL_EXPIRED
        if now < oac["t_from"] - skew:
            return Decision.REJECTED, Reason.CREDENTIAL_NOT_YET_VALID
        if now > asg["valid_until"]:
            return Decision.REJECTED, Reason.ASSIGNMENT_EXPIRED
        srow = self.db.execute("SELECT blob_b, blob_s FROM status_cache WHERE package_id=?", (package_id,)).fetchone()
        if not srow:
            if system["status_age_limit"] != "none":
                return Decision.DEFERRED, Reason.STATUS_UNAVAILABLE
            self.ctx.update(status_age_s=max(0, now - oac["fresh"]["t_status"]), status_blob=None)
            return None
        st = open_status(self.server_pk, {"b": srow[0], "s": srow[1]})
        if st["t_status"] > now + skew:
            return Decision.REJECTED, Reason.STATUS_FUTURE_DATED
        if st["status"] == "REVOKED":
            return Decision.REJECTED, Reason.STATUS_REVOKED
        self.ctx.update(status_age_s=max(0, now - st["t_status"]), status_blob={"b": srow[0], "s": srow[1]})
        return None

    def _failed(self, package_id: str) -> int:
        r = self.db.execute("SELECT count FROM failed_attempts WHERE package_id=?", (package_id,)).fetchone()
        return r[0] if r else 0

    def _bump_failed(self, package_id: str) -> None:
        self.db.execute("INSERT INTO failed_attempts VALUES(?,1) ON CONFLICT(package_id) DO UPDATE SET count=count+1", (package_id,))

    # ------------------------------------------------------------ AOAP
    def make_challenge(self, clock: dict, probe: bool = False) -> Transfer:
        oac = self.ctx["oac"]
        req = "UV" if (probe or self.ctx.get("level") == FareLevel.STEP_UP.value) else "STANDARD"
        ch = aoap.new_challenge(oac["order_id"], oac["package_id"], self.pk, clock["value"] or 0, req)
        self.db.execute("INSERT INTO sessions VALUES(?,?,?,?,?)", (ch["sid"], oac["package_id"], encode_canonical(ch), "PENDING", int(probe)))
        self.ctx["probe_challenge" if probe else "challenge"] = ch
        return self.port.emit("CHALLENGE", ch)

    def _read_response(self, transfer: Transfer | None):
        if transfer is None:
            return None, Reason.NO_RESPONSE
        try:
            r = self.port.receive(transfer, "RESPONSE")
        except EnvelopeError as exc:
            return None, exc.reason
        return r, None

    def on_response(self, transfer: Transfer | None, clock: dict) -> dict:
        ch = self.ctx["challenge"]
        r, err = self._read_response(transfer)
        if r is None:
            return self._final(Decision.DEFERRED if err in (Reason.NO_RESPONSE, Reason.QR_DECODE_FAILED) else Decision.REJECTED, err)
        sid = r.get("sid")
        if sid != ch["sid"]:
            used = self.db.execute("SELECT 1 FROM used_sids WHERE sid=?", (sid,)).fetchone() if isinstance(sid, bytes) else None
            self._bump_failed(ch["package_id"])
            return self._final(Decision.REJECTED, Reason.SESSION_REPLAYED if used else Reason.SESSION_MISMATCH)
        if self.db.execute("SELECT 1 FROM used_sids WHERE sid=?", (sid,)).fetchone():
            return self._final(Decision.REJECTED, Reason.SESSION_REPLAYED)
        now = clock.get("value")
        if now is None or now - ch["t_challenge"] > self.policy["challenge_lifetime_s"]:
            return self._final(Decision.REJECTED, Reason.SESSION_EXPIRED)
        oac = self.ctx["oac"]
        if not aoap.verify_response(oac["pk_a"], ch, r.get("sig_a")):
            self._bump_failed(ch["package_id"])
            return self._final(Decision.REJECTED, Reason.BAD_RECIPIENT_SIGNATURE)
        if self.ctx.get("level") == FareLevel.STEP_UP.value:
            if r.get("sig_uv") is None:
                return self._final(Decision.DEFERRED, Reason.STEP_UP_UNAVAILABLE)
            if not aoap.verify_uv(oac.get("pk_a_uv"), ch, r.get("sig_uv")):
                self._bump_failed(ch["package_id"])
                return self._final(Decision.REJECTED, Reason.STEP_UP_FAILED)
        self.db.execute("INSERT INTO used_sids VALUES(?,?)", (sid, now))
        self.db.execute("UPDATE sessions SET state='CONSUMED' WHERE sid=?", (sid,))
        self.ctx.update(sig_a=r["sig_a"], sig_uv=r.get("sig_uv"))
        return self._final(Decision.AUTHORIZED, Reason.OK)

    def on_probe(self, transfer: Transfer | None) -> dict:
        """Measurement-only probe (decision replay): does the presenter produce a valid
        recipient signature and a valid independent UV signature? Never changes decisions."""
        ch = self.ctx["probe_challenge"]
        r, _ = self._read_response(transfer)
        oac = self.ctx["oac"]
        self.db.execute("UPDATE sessions SET state='PROBED' WHERE sid=?", (ch["sid"],))
        if r is None or r.get("sid") != ch["sid"]:
            return {"sig_ok": False, "uv": "unavailable"}
        sig_ok = aoap.verify_response(oac["pk_a"], ch, r.get("sig_a"))
        uv = "unavailable" if r.get("sig_uv") is None else ("valid" if aoap.verify_uv(oac.get("pk_a_uv"), ch, r.get("sig_uv")) else "invalid")
        return {"sig_ok": sig_ok, "uv": uv}

    def auth_result(self, clock: dict) -> Transfer:
        ch = self.ctx.get("challenge")
        t_i = clock.get("value") if self.ctx.get("decision") == Decision.AUTHORIZED.value else None
        self.ctx["t_i"] = t_i
        return self.port.emit("AUTH_RESULT", {"sid": ch["sid"] if ch else None, "decision": self.ctx.get("decision"),
                                              "reason": self.ctx.get("reason"), "level": self.ctx.get("level"), "t_i": t_i})

    # ------------------------------------------------------------ handover evidence
    def on_handover(self, transfer: Transfer | None) -> dict:
        """Called only after the orchestrator's simulated physical-handover trigger."""
        prof = self.ctx["profile"]
        if self.ctx.get("decision") != Decision.AUTHORIZED.value:
            raise RuntimeError("no handover record may be created before authorization")
        oac, ch = self.ctx["oac"], self.ctx.get("challenge")
        record: dict[str, Any] = {"t_i": self.ctx["t_i"]}
        state, reason = HandoverState.COMPLETE, Reason.OK
        if prof["receipt"] == "basic":
            record.update(order_id=oac["order_id"], package_id=oac["package_id"], nonce=secrets.token_bytes(16))
        elif prof["receipt"] == "signed":
            record["sig_a"] = None
            if transfer is None:
                state, reason = HandoverState.INCOMPLETE, Reason.HANDOVER_INCOMPLETE
            else:
                try:
                    m = self.port.receive(transfer, "RECEIPT_ACK")
                    body = dshr.receipt_body(oac["order_id"], oac["package_id"], record["t_i"], oac["pk_a"], oac["pk_b"])
                    if m.get("sid") == ch["sid"] and dshr.verify_receipt(oac["pk_a"], body, m.get("sig_a")):
                        record["sig_a"] = m["sig_a"]
                    else:
                        state, reason = HandoverState.INCOMPLETE, Reason.HANDOVER_BAD_SIGNATURE
                except EnvelopeError as exc:
                    state, reason = HandoverState.INCOMPLETE, exc.reason
        else:
            h_auth = dshr.transcript_hash(self.ctx["oac_blob"]["b"], ch, self.ctx["sig_a"], self.ctx.get("sig_uv"), self.ctx["level"])
            st = dshr.statement(oac["order_id"], oac["package_id"], ch["sid"], h_auth, record["t_i"], oac["pk_a"], oac["pk_b"])
            record.update(stmt=st, sig_da=None, sig_db=None)
            if transfer is None:
                state, reason = HandoverState.INCOMPLETE, Reason.HANDOVER_INCOMPLETE
            else:
                try:
                    m = self.port.receive(transfer, "HANDOVER_ACK")
                    if m.get("sid") != ch["sid"] or m.get("d") != dshr.statement_digest(st):
                        state, reason = HandoverState.INCOMPLETE, Reason.HANDOVER_STATEMENT_MISMATCH
                    elif not dshr.verify_statement(oac["pk_a"], st, m.get("sig_da")):
                        state, reason = HandoverState.INCOMPLETE, Reason.HANDOVER_BAD_SIGNATURE
                    else:
                        record["sig_da"] = m["sig_da"]
                        record["sig_db"] = dshr.sign_statement(self.key, st)
                except EnvelopeError as exc:
                    state, reason = HandoverState.INCOMPLETE, exc.reason
        bundle = {"system": prof["name"], "courier_pk": self.pk, "oac": self.ctx["oac_blob"],
                  "status": self.ctx.get("status_blob"), "challenge": ch, "sig_a": self.ctx.get("sig_a"),
                  "sig_uv": self.ctx.get("sig_uv"), "level": self.ctx.get("level"), "record": record}
        sid_or_nonce = ch["sid"] if ch else record["nonce"]
        eid = dshr.event_id(oac["order_id"], oac["package_id"], sid_or_nonce, self.pk)
        upload = seal(self.key, DOMAIN_UPLOAD, bundle)
        self.db.execute("INSERT OR REPLACE INTO pending_records VALUES(?,?,?,?,?,?,0)",
                        (eid, oac["package_id"], prof["name"], int(state == HandoverState.COMPLETE),
                         encode_canonical(upload), "PENDING"))
        self.ctx.update(event_id=eid, handover_state=state.value, handover_reason=reason.value)
        return {"handover_state": state.value, "reason": reason.value, "event_id": eid}

    # ------------------------------------------------------------ reconnect
    def pending_uploads(self) -> list[tuple[str, dict]]:
        rows = self.db.execute("SELECT event_id, bundle_cbor FROM pending_records WHERE upload_state='PENDING'").fetchall()
        return [(eid, decode_canonical(b)) for eid, b in rows]

    def get_upload(self, event_id: str) -> dict | None:
        r = self.db.execute("SELECT bundle_cbor FROM pending_records WHERE event_id=?", (event_id,)).fetchone()
        return decode_canonical(r[0]) if r else None

    def mark_uploaded(self, event_id: str, decision: str) -> None:
        self.db.execute("UPDATE pending_records SET upload_state=?, attempts=attempts+1 WHERE event_id=?", (decision, event_id))

    def tamper_pending(self, event_id: str) -> None:
        """S17 attack injection: a malicious courier edits a signed DSHR field after signing
        and re-authenticates the upload with his own key."""
        up = self.get_upload(event_id)
        body = decode_canonical(up["b"])
        rec = body["record"]
        rec["t_i"] = rec["t_i"] - 3600
        if isinstance(rec.get("stmt"), dict):
            rec["stmt"]["t_i"] = rec["t_i"]
        new = seal(self.key, DOMAIN_UPLOAD, body)
        self.db.execute("UPDATE pending_records SET bundle_cbor=? WHERE event_id=?", (encode_canonical(new), event_id))

    def take_measurements(self) -> list[dict]:
        m, self.port.measurements = self.port.measurements, []
        return m

    def queue_bytes(self) -> int:
        return sum(p.stat().st_size for p in self.home.glob("bob.db*"))

    def close(self):
        self.db.close()
