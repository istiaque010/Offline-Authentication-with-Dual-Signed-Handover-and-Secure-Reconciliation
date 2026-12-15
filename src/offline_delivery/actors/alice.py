"""Alice: customer device actor. Holds skA (and optionally a separate simulated UV-gated
key skA_uv) in her own home directory. Never sees server state or ground truth."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..constants import Reason
from ..crypto.canonical import encode_canonical
from ..crypto.keys import KeyPair
from ..protocol import aoap, dshr
from ..protocol.messages import ProtocolError
from ..protocol.oac import open_oac
from ..storage.repositories import connect
from ..transport.envelope import EnvelopeError
from ..transport.offline_channel import QrPort, QrSettings, Transfer


class Alice:
    role = "alice"

    def __init__(self, home: Path, qr: QrSettings, synchronous: str = "NORMAL"):
        self.home = Path(home)
        self.home.mkdir(parents=True, exist_ok=True)
        self.db = connect(self.home / "alice.db", "alice", synchronous=synchronous)
        self.port = QrPort(self.role, self.home, qr)
        self._oacs: dict[str, dict] = {}       # package_id -> {"blob":..., "body":...}
        self._sessions: dict[bytes, dict] = {}  # sid -> {challenge, sig_a, sig_uv, level, t_i}
        self.server_pk: bytes | None = None
        self.last_error: str | None = None

    # ----------------------------------------------------------- enrolment
    def enroll(self, customer_id: str, with_uv: bool) -> dict[str, Any]:
        """Generate keys locally; only public keys leave the device."""
        k = KeyPair.generate()
        k.save(self.home / "keys" / "ska.key")
        uv_pk = None
        if with_uv:
            u = KeyPair.generate()
            u.save(self.home / "keys" / "ska_uv.key")
            uv_pk = u.public_bytes
        self.db.execute("INSERT OR REPLACE INTO identity VALUES(?,?,?,?)",
                        (customer_id, "keys/ska.key", "keys/ska_uv.key" if with_uv else None, k.public_bytes))
        return {"pk": k.public_bytes, "uv_pk": uv_pk}

    def _key(self) -> KeyPair:
        return KeyPair.load(self.home / "keys" / "ska.key")

    def _uv_key(self) -> KeyPair | None:
        p = self.home / "keys" / "ska_uv.key"
        return KeyPair.load(p) if p.exists() else None

    def provision(self, server_pk: bytes, oac_blob: dict) -> None:
        self.server_pk = server_pk
        body = open_oac(server_pk, oac_blob)
        self._oacs[body["package_id"]] = {"blob": oac_blob, "body": body}
        self.db.execute("INSERT OR REPLACE INTO oacs VALUES(?,?,?,?,?)",
                        (body["oac_id"], body["order_id"], body["package_id"], oac_blob["b"], oac_blob["s"]))

    # ----------------------------------------------------------- protocol
    def present(self, system: dict, package_id: str) -> Transfer:
        mtype = "TOKEN" if system["credential"] == "bearer_token" else "OAC"
        return self.port.emit(mtype, {"oac": self._oacs[package_id]["blob"]})

    def answer_challenge(self, transfer: Transfer, user_present: bool = True) -> Transfer | None:
        try:
            ch = self.port.receive(transfer, "CHALLENGE")
            mine = self._oacs.get(ch.get("package_id"))
            ok = (mine is not None and ch.get("order_id") == mine["body"]["order_id"]
                  and ch.get("pk_b") == mine["body"]["pk_b"] and isinstance(ch.get("sid"), bytes))
            self.db.execute("INSERT OR REPLACE INTO challenges VALUES(?,?,?,?,?,?)",
                            (ch.get("sid", b""), str(ch.get("order_id")), str(ch.get("package_id")),
                             encode_canonical(ch), int(ok), "OK" if ok else Reason.CHALLENGE_BINDING_MISMATCH.value))
            if not ok:
                self.last_error = Reason.CHALLENGE_BINDING_MISMATCH.value
                return None
            sig_a = aoap.sign_challenge(self._key(), ch)
            sig_uv = None
            if ch.get("policy_req") == "UV":
                uv = self._uv_key()
                if uv is not None and user_present:  # simulated user-verification gate
                    sig_uv = aoap.sign_challenge_uv(uv, ch)
            self._sessions[ch["sid"]] = {"challenge": ch, "sig_a": sig_a, "sig_uv": sig_uv}
            self.db.execute("INSERT OR REPLACE INTO responses VALUES(?,?,?)", (ch["sid"], sig_a, sig_uv))
            return self.port.emit("RESPONSE", {"sid": ch["sid"], "sig_a": sig_a, "sig_uv": sig_uv})
        except (EnvelopeError, ProtocolError) as exc:
            self.last_error = str(exc)
            return None

    def on_result(self, transfer: Transfer) -> dict:
        res = self.port.receive(transfer, "AUTH_RESULT")
        s = self._sessions.get(res.get("sid"))
        if s is not None:
            s.update(level=res.get("level"), t_i=res.get("t_i"), decision=res.get("decision"))
        self.db.execute("INSERT OR REPLACE INTO results VALUES(?,?,?,?)",
                        (res.get("sid") or b"", res.get("decision"), res.get("level"), res.get("t_i")))
        return res

    def sign_handover(self, system: dict, package_id: str, sid: bytes | None, local_now: int,
                      tolerance_s: int, withhold: bool = False) -> Transfer | None:
        """Acknowledge the simulated physical handover. Alice builds the statement from her
        OWN record and signs it only if the proposed handover time is plausible."""
        if withhold:
            return None
        body = self._oacs[package_id]["body"]
        if system["receipt"] == "basic":
            return None
        s = self._sessions.get(sid)
        if s is None or s.get("decision") != "AUTHORIZED" or abs(s["t_i"] - local_now) > tolerance_s:
            self.last_error = Reason.HANDOVER_TIME_SKEW.value
            return None
        if system["receipt"] == "signed":
            rb = dshr.receipt_body(body["order_id"], package_id, s["t_i"], body["pk_a"], body["pk_b"])
            return self.port.emit("RECEIPT_ACK", {"sid": sid, "sig_a": dshr.sign_receipt(self._key(), rb)})
        h_auth = dshr.transcript_hash(self._oacs[package_id]["blob"]["b"], s["challenge"], s["sig_a"], s["sig_uv"], s["level"])
        st = dshr.statement(body["order_id"], package_id, sid, h_auth, s["t_i"], body["pk_a"], body["pk_b"])
        sig = dshr.sign_statement(self._key(), st)
        self.db.execute("INSERT OR REPLACE INTO handover_acks VALUES(?,?,?)", (sid, encode_canonical(st), sig))
        return self.port.emit("HANDOVER_ACK", {"sid": sid, "d": dshr.statement_digest(st), "sig_da": sig})

    def take_measurements(self) -> list[dict]:
        m, self.port.measurements = self.port.measurements, []
        return m

    def close(self):
        self.db.close()
