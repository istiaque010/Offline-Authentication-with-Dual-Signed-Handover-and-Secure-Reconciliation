"""Orchestrator. Owns virtual time, simulated connectivity, scenario ground truth and the
offline channel. It provisions actors ONLY with the signed objects the protocol defines
and scores outcomes against ground truth only AFTER decisions are made.
"""
from __future__ import annotations

import shutil
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from ..baselines.proposed import all_profiles
from ..crypto.signatures import OPS
from ..constants import Decision, HandoverState, SarDecision
from ..transport.offline_channel import OfflineChannel, QrSettings
from .alice import Alice
from .attacker import Mallory, RelayAttacker
from .bob import Bob
from .server import Server


def _clock(true_t: int, skew: int = 0, trusted: bool = True, unc: int = 0, online: bool = False) -> dict:
    return {"value": (true_t + skew) if trusted else None, "trusted": trusted, "uncertainty_s": unc, "online": online}


class World:
    """One isolated simulation universe for one system (B1/B2/B3/PROPOSED)."""

    def __init__(self, root: Path, system: str, cfg: dict, qr: QrSettings, b3_max_age_s: int | None = None,
                 fare_override: dict | None = None, policy_max_age_s: int | None = None, hosting: str = "inprocess"):
        self.root = Path(root)
        if self.root.exists():
            shutil.rmtree(self.root)
        self.root.mkdir(parents=True)
        self.cfg, self.qr, self.system = cfg, qr, system
        self.profiles = {k: asdict(v) for k, v in all_profiles(b3_max_age_s).items()}
        self.profile = self.profiles[system]
        sync = cfg["default"]["sqlite"]
        self.server = Server(self.root / "server", synchronous=sync["server_synchronous"])
        self.actor_sync = sync["actor_synchronous"]
        fare_cfg = fare_override or cfg["fare"]
        self.policy = self.server.publish_policy(fare_cfg, fare_cfg["policy"]["policy_id"], 1, policy_max_age_s)
        self.channel = OfflineChannel()
        self.hosting = hosting
        self._alices: dict[str, Any] = {}
        self._bobs: dict[str, Any] = {}
        self.extra_measurements: list[dict] = []

    # ---------------------------------------------------------------- actors
    def _make(self, cls, home: Path, *args):
        if self.hosting == "subprocess":
            from .isolation import ActorProxy
            return ActorProxy(cls.__name__, home, self.qr, self.actor_sync, forbidden=[self.root / "server"], extra=args)
        return cls(home, self.qr, *args, synchronous=self.actor_sync) if args else cls(home, self.qr, synchronous=self.actor_sync)

    def alice(self, customer_id: str, device_class: str, t: int):
        if customer_id not in self._alices:
            home = self.root / "alice" / customer_id
            a = self._make(Alice, home)
            keys = a.enroll(customer_id, with_uv=(device_class == "uv"))
            self.server.register_customer(customer_id, keys["pk"], keys["uv_pk"], device_class, t)
            self.channel.register(f"alice:{customer_id}", home / "inbox")
            self._alices[customer_id] = a
        return self._alices[customer_id]

    def bob(self, courier_id: str):
        if courier_id not in self._bobs:
            home = self.root / "bob" / courier_id
            b = self._make(Bob, home)
            pk = b.enroll(courier_id)
            self.server.register_courier(courier_id, pk)
            b.provision(self.server.public_key, self.policy[1])
            self.channel.register(f"bob:{courier_id}", home / "inbox")
            self._bobs[courier_id] = b
        return self._bobs[courier_id]

    def close(self):
        for a in list(self._alices.values()) + list(self._bobs.values()):
            a.close()
        self.server.close()

    # ---------------------------------------------------------------- Phase I
    def provision_case(self, c: dict) -> dict:
        """Online preparation. Returns what each actor knows at outage start (for audit)."""
        s = self.server
        alice = self.alice(c["customer_id"], c["device_class"], c["t_order"])
        bob = self.bob(c["courier_id"])
        s.create_order(c["order_id"], c["package_id"], c["customer_id"], c["value_krw"], c["t_order"])
        asg = s.assign(f"ASG-{c['case_id']}", c["order_id"], c["package_id"], c["courier_id"], c["t_order"],
                       c["t_order"] + self.policy[0]["oac_validity_s"])
        if c["revocation_at"] is not None:
            subj = {"cancel": ("order", c["order_id"]), "reassign": ("assignment", c["package_id"]),
                    "account_compromise": ("order", c["order_id"])}[c["revocation_reason"]]
            # account compromise revokes THIS order's recipient credential; customer-wide revocation
            # would leak across independent cases sharing a customer (DECISIONS D-23)
            s.add_revocation(f"REV-{c['case_id']}", subj[0], subj[1], c["revocation_at"], c["revocation_reason"])
        snap0 = s.snapshot(c["package_id"], c["t_order"])
        oac = s.issue_oac(f"OAC-{c['case_id']}", c["order_id"], c["t_order"], snap0, self.policy)
        alice.provision(s.public_key, oac)
        bob.add_assignment(asg)
        # Bob's last authenticated status sync happens at t_status (online: at decision time)
        bob.update_status(s.snapshot(c["package_id"], c["t_status"]))
        return {"oac": oac, "assignment": asg}

    # ---------------------------------------------------------------- Phase II
    def _presenter(self, c: dict, oac: dict, alice: Alice, bob: Bob):
        if c["attack"] == "none":
            return alice, f"alice:{c['customer_id']}"
        if c["attack"] == "relay":
            rinbox = self.root / "relay" / c["case_id"] / "inbox"
            rinbox.mkdir(parents=True, exist_ok=True)
            self.channel.register(f"relay:{c['case_id']}", rinbox)
            return RelayAttacker(alice, self.channel, f"alice:{c['customer_id']}"), f"relay:{c['case_id']}"
        home = self.root / "mallory" / c["case_id"]
        m = self._make(Mallory, home, c["attack"])
        self.channel.register(f"mallory:{c['case_id']}", home / "inbox")
        kw: dict[str, Any] = {}
        if c["attack"] == "compromise":  # attack injection: copy of Alice's key file(s)
            akeys = self.root / "alice" / c["customer_id"] / "keys"
            kw["stolen_ska"] = (akeys / "ska.key").read_bytes()
            if c["uv_compromised"] and (akeys / "ska_uv.key").exists():
                kw["stolen_uv"] = (akeys / "ska_uv.key").read_bytes()
        if c["attack"] == "substitution":
            # attacker's own legitimately issued OAC for another package assigned to the same courier
            oc = dict(c, case_id=c["case_id"] + "-ATT", order_id=c["order_id"] + "-ATT", package_id=c["package_id"] + "-ATT",
                      customer_id="ATT-" + c["case_id"], attack="none", revocation_at=None)
            from ..crypto.keys import KeyPair
            own = KeyPair.generate()
            self.server.register_customer(oc["customer_id"], own.public_bytes, None, "software", c["t_order"])
            self.server.create_order(oc["order_id"], oc["package_id"], oc["customer_id"], c["value_krw"], c["t_order"])
            self.server.assign(f"ASG-{oc['case_id']}", oc["order_id"], oc["package_id"], c["courier_id"], c["t_order"],
                               c["t_order"] + self.policy[0]["oac_validity_s"])
            snap = self.server.snapshot(oc["package_id"], c["t_order"])
            kw["own_oac"] = self.server.issue_oac(f"OAC-{oc['case_id']}", oc["order_id"], c["t_order"], snap, self.policy)
            kw["own_key"] = own.private_bytes()
        if c["attack"] == "replay" and self.profile["holder_proof"]:
            # earlier aborted visit: Alice answered a genuine challenge; attacker photographed the response QR
            ck = _clock(c["t_decision"] - 900, c["clock_skew_s"], True, c["clock_unc_s"])
            r = bob.begin(self.profile, c["package_id"], self.channel.deliver(alice.present(self.profile, c["package_id"]),
                                                                              f"bob:{c['courier_id']}"), ck)
            if not r["final"]:
                ch = bob.make_challenge(ck)
                resp = alice.answer_challenge(self.channel.deliver(ch, f"alice:{c['customer_id']}"))
                if resp is not None:
                    kw["recorded_response"] = m.observe_response(self.channel.deliver(resp, f"mallory:{c['case_id']}"))
        m.arm(self.server.public_key, oac, c["package_id"], **kw)
        return m, f"mallory:{c['case_id']}"

    def run_case(self, c: dict, probe: bool = False) -> dict[str, Any]:
        """Execute one delivery attempt end to end; returns a trial record."""
        prov = self.provision_case(c)
        alice = self._alices[c["customer_id"]]
        bob = self._bobs[c["courier_id"]]
        prof = self.profile
        bob_inbox = f"bob:{c['courier_id']}"
        presenter, p_inbox = self._presenter(c, prov["oac"], alice, bob)
        bclk = _clock(c["t_decision"], c["clock_skew_s"], c["trusted_clock"], c["clock_unc_s"], c["online"])
        aclk = _clock(c["t_decision"])
        rec: dict[str, Any] = {"case_id": c["case_id"], "system": self.system, "family": c["family"],
                               "transport": self.qr.mode}
        ops0, q0 = OPS.copy(), len(self.channel.log)
        t0 = time.perf_counter()
        r = bob.begin(prof, c["package_id"], self.channel.deliver(presenter.present(prof, c["package_id"]), bob_inbox), bclk)
        t_oac = time.perf_counter()
        sid = None
        if not r["final"]:
            ch = bob.make_challenge(bclk)
            resp = presenter.answer_challenge(self.channel.deliver(ch, p_inbox))
            r = bob.on_response(self.channel.deliver(resp, bob_inbox) if resp is not None else None, bclk)
        t_auth = time.perf_counter()
        ops1, q1 = OPS.copy(), len(self.channel.log)
        decision = r["decision"]
        trace = r["trace"]
        res_t = bob.auth_result(bclk)
        try:
            ares = presenter.on_result(self.channel.deliver(res_t, p_inbox))
            sid = ares.get("sid")
        except Exception:  # attacker presenters may not parse results; irrelevant to Bob's decision
            sid = None
        handover = HandoverState.NOT_ATTEMPTED.value
        event_ids: list[str] = []
        if decision == Decision.AUTHORIZED.value:
            if c["physical_handover"]:
                # [SIMULATOR] physical handover event (simulated, never inferred from crypto success)
                ack = presenter.sign_handover(prof, c["package_id"], sid, aclk["value"],
                                              self.policy[0]["handover_time_tolerance_s"], withhold=c["alice_withholds_ack"])
                h = bob.on_handover(self.channel.deliver(ack, bob_inbox) if ack is not None else None)
                handover = h["handover_state"]
                event_ids.append(h["event_id"])
            else:
                handover = HandoverState.NOT_SIMULATED.value
        t_hand = time.perf_counter()
        ops2, q2 = OPS.copy(), len(self.channel.log)
        # optional second (conflicting) session for the same package (S20)
        for _ in range(c["conflict_sessions"] - 1):
            r2 = bob.begin(prof, c["package_id"], self.channel.deliver(alice.present(prof, c["package_id"]), bob_inbox), bclk)
            if not r2["final"]:
                ch2 = bob.make_challenge(bclk)
                resp2 = alice.answer_challenge(self.channel.deliver(ch2, f"alice:{c['customer_id']}"))
                r2 = bob.on_response(self.channel.deliver(resp2, bob_inbox) if resp2 else None, bclk)
            if r2["decision"] == Decision.AUTHORIZED.value:
                rt = bob.auth_result(bclk)
                a2 = alice.on_result(self.channel.deliver(rt, f"alice:{c['customer_id']}"))
                ack2 = alice.sign_handover(prof, c["package_id"], a2.get("sid"), aclk["value"],
                                           self.policy[0]["handover_time_tolerance_s"])
                h2 = bob.on_handover(self.channel.deliver(ack2, bob_inbox) if ack2 is not None else None)
                event_ids.append(h2["event_id"])
        if c["tamper_dshr"] and event_ids:
            bob.tamper_pending(event_ids[0])
        # measurement-only probe for decision replay (never alters the decision above)
        probe_res = None
        if probe and prof["holder_proof"] and trace.get("pre_decision") == "PASS":
            pch = bob.make_challenge(bclk, probe=True)
            presp = presenter.answer_challenge(self.channel.deliver(pch, p_inbox))
            probe_res = bob.on_probe(self.channel.deliver(presp, bob_inbox) if presp is not None else None)
        # ---------------- Phase III: reconnect + SAR
        sar = []
        for eid in event_ids:
            up = bob.get_upload(eid)
            for k in range(c["duplicate_uploads"]):
                if c["server_restart"] and k == 1:
                    self.restart_server()
                out = self.server.reconcile(up, c["t_reconnect"], self.profiles)
                sar.append(out)
            if c["duplicate_uploads"] > 0:
                bob.mark_uploaded(eid, sar[-1]["decision"])
        t_end = time.perf_counter()
        ops3 = OPS.copy()
        rec["ops"] = {"auth": dict(ops1 - ops0), "handover": dict(ops2 - ops1), "sar": dict(ops3 - ops2),
                      "qr_auth": q1 - q0, "qr_handover": q2 - q1}
        rec.update({
            "decision": decision, "reason": r["reason"], "fare_level": trace.get("level"), "risk": trace.get("risk"),
            "policy_step_up_threshold": self.policy[0]["fare"]["step_up_pm"] / 1000,
            "policy_max_status_age_s": self.policy[0]["max_status_age_s"],
            "policy_assurance_floor": self.policy[0].get("assurance_floor", "none"),
            "pre_decision": trace.get("pre_decision"), "pre_reason": trace.get("pre_reason"),
            "status_age_s": trace.get("status_age_s"), "has_uv": trace.get("has_uv"), "online": c["online"],
            "clock_unc_s": c["clock_unc_s"], "failed_attempts": trace.get("failed_attempts") or 0,
            "handover_state": handover, "n_events": len(event_ids),
            "sar_decisions": "|".join(s["decision"] for s in sar) or SarDecision.NOT_UPLOADED.value,
            "sar_reasons": "|".join(s["reason"] for s in sar),
            "sar_final": self._final_sar(sar), "fulfillments": self.server.fulfillment_count(c["package_id"]),
            "sar_latency_ms": "|".join(f"{s['latency_ms']:.3f}" for s in sar),
            "probe_sig_ok": None if probe_res is None else probe_res["sig_ok"],
            "probe_uv": None if probe_res is None else probe_res["uv"],
            "t_oac_ms": (t_oac - t0) * 1000, "t_auth_ms": (t_auth - t0) * 1000,
            "t_handover_ms": (t_hand - t_auth) * 1000, "t_sar_ms": (t_end - t_hand) * 1000,
            "t_total_ms": (t_end - t0) * 1000,
        })
        if c["attack"] not in ("none", "relay"):  # per-case attacker actor (in-process or subprocess)
            self.extra_measurements += presenter.take_measurements()
            presenter.close()
        return rec

    @staticmethod
    def _final_sar(sar: list[dict]) -> str:
        if not sar:
            return SarDecision.NOT_UPLOADED.value
        firsts = [s for s in sar if s["decision"] != SarDecision.ALREADY_PROCESSED.value]
        return firsts[0]["decision"] if firsts else sar[0]["decision"]

    def restart_server(self):
        """Simulated server process restart: close and reopen the authoritative DB."""
        sync = self.cfg["default"]["sqlite"]["server_synchronous"]
        cache = self.server.policy_cache
        self.server.close()
        self.server = Server(self.root / "server", synchronous=sync)
        self.server.policy_cache = cache

    def qr_measurements(self) -> list[dict]:
        out, self.extra_measurements = self.extra_measurements, []
        for a in list(self._alices.values()) + list(self._bobs.values()):
            out += a.take_measurements()
        return out
