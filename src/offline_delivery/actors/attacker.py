"""Attacker presenters. Each attacker has only the capabilities its scenario grants:

* forged        : observed OAC QR, edits pk_a to its own key, keeps issuer signature
* impersonation : observed (unmodified) OAC QR, lacks skA, signs with its own key
* replay        : observed OAC QR + a recorded RESPONSE QR from an earlier session
* substitution  : a valid OAC for a different package (its own order) + its own key
* compromise    : copies of skA (and, with configured probability, of skA_uv)
* relay         : forwards QR images to/from the real Alice in real time
"""
from __future__ import annotations

from pathlib import Path

from ..crypto.canonical import decode_canonical, encode_canonical
from ..crypto.keys import KeyPair
from ..transport.envelope import EnvelopeError
from ..transport.offline_channel import OfflineChannel, QrSettings, Transfer
from .alice import Alice


class Mallory(Alice):
    role = "mallory"

    def __init__(self, home: Path, qr: QrSettings, attack: str, synchronous: str = "NORMAL"):
        super().__init__(home, qr, synchronous)
        self.attack = attack
        self.recorded_response: dict | None = None
        self._raw_oac: dict[str, dict] = {}

    def arm(self, server_pk: bytes, observed_oac: dict, target_package: str, stolen_ska: bytes | None = None,
            stolen_uv: bytes | None = None, own_oac: dict | None = None, own_key: bytes | None = None,
            recorded_response: dict | None = None) -> None:
        keys = self.home / "keys"
        if stolen_ska is not None:
            KeyPair.from_seed(stolen_ska).save(keys / "ska.key")
        elif own_key is not None:
            KeyPair.from_seed(own_key).save(keys / "ska.key")
        else:
            KeyPair.generate().save(keys / "ska.key")
        if stolen_uv is not None:
            KeyPair.from_seed(stolen_uv).save(keys / "ska_uv.key")
        self.server_pk = server_pk
        blob = observed_oac
        if self.attack == "forged":
            body = decode_canonical(observed_oac["b"])
            body["pk_a"] = self._key().public_bytes
            body["pk_a_uv"] = None
            blob = {"b": encode_canonical(body), "s": observed_oac["s"]}  # original signature, altered payload
        if self.attack == "substitution" and own_oac is not None:
            blob = own_oac
        self._raw_oac[target_package] = blob
        body = decode_canonical(blob["b"])
        self._oacs[target_package] = {"blob": blob, "body": body}
        self._oacs[body["package_id"]] = {"blob": blob, "body": body}
        self.recorded_response = recorded_response

    def observe_response(self, transfer: Transfer) -> dict | None:
        """Decode a photographed RESPONSE QR (passive observation)."""
        try:
            return self.port.receive(transfer, "RESPONSE")
        except EnvelopeError:
            return None

    def present(self, system: dict, package_id: str) -> Transfer:
        mtype = "TOKEN" if system["credential"] == "bearer_token" else "OAC"
        return self.port.emit(mtype, {"oac": self._raw_oac[package_id]})

    def answer_challenge(self, transfer: Transfer, user_present: bool = True) -> Transfer | None:
        if self.attack == "replay" and self.recorded_response is not None:
            try:
                self.port.receive(transfer, "CHALLENGE")
            except EnvelopeError:
                return None
            return self.port.emit("RESPONSE", self.recorded_response)
        if self.attack == "substitution":
            # signs the challenge with its own (validly bound) key, ignoring package checks
            try:
                ch = self.port.receive(transfer, "CHALLENGE")
            except EnvelopeError:
                return None
            from ..protocol import aoap
            sig = aoap.sign_challenge(self._key(), ch)
            return self.port.emit("RESPONSE", {"sid": ch["sid"], "sig_a": sig, "sig_uv": None})
        # forged / impersonation / compromise: behave like Alice using whatever keys it holds;
        # bypass Alice's own binding check by registering the challenge's package
        return super().answer_challenge(transfer, user_present=True)


class RelayAttacker:
    """Live relay: every QR image is forwarded to/from the genuine Alice."""

    role = "relay"

    def __init__(self, alice: Alice, channel: OfflineChannel, alice_inbox: str):
        self.alice, self.channel, self.alice_inbox = alice, channel, alice_inbox

    def present(self, system: dict, package_id: str) -> Transfer:
        return self.alice.present(system, package_id)

    def answer_challenge(self, transfer: Transfer, user_present: bool = True) -> Transfer | None:
        return self.alice.answer_challenge(self.channel.deliver(transfer, self.alice_inbox), user_present=True)

    def on_result(self, transfer: Transfer) -> dict:
        return self.alice.on_result(self.channel.deliver(transfer, self.alice_inbox))

    def sign_handover(self, *a, **kw):
        return self.alice.sign_handover(*a, **kw)

    @property
    def port(self):
        return self.alice.port
