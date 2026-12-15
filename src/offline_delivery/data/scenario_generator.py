"""Deterministic scenario-manifest generation (workload seeds are explicit; cryptographic
keys/nonces are generated at run time from the OS CSPRNG and are NOT in the manifest).

Every case row contains:
  * provisioning facts (order/package/customer/courier ids, value, device class, times)
  * perturbations (attack, revocation, clock, handover behaviour)
  * evaluator-only ground truth (``truth_*`` fields) - never given to Alice/Bob.
"""
from __future__ import annotations

import hashlib
import math
from typing import Any

import numpy as np

H = 3600
ATTACKS = ("forged", "impersonation", "replay", "substitution", "compromise", "relay")
FAMILIES = {
    "S01": "Normal online delivery", "S02": "Valid offline delivery", "S03": "Low-value offline package",
    "S04": "High-value offline package", "S05": "Short outage", "S06": "Extended outage (within limit)",
    "S07": "Beyond freshness limit", "S08": "Revocation during outage", "S09": "Forged OAC QR",
    "S10": "Alice impersonation", "S11": "Replay of response QR", "S12": "Order/package substitution",
    "S13": "Alice key compromise", "S14": "QR relay", "S15": "Valid dual-signed handover",
    "S16": "Missing Alice handover signature", "S17": "Tampered DSHR", "S18": "Successful reconciliation",
    "S19": "Duplicate uploads / restart", "S20": "Conflicting handovers",
}


def device_class_of(customer_id: str, uv_share: float) -> str:
    """Device class is a stable CUSTOMER attribute (keys are enrolled once per customer)."""
    u = int(hashlib.sha256(("dev:" + customer_id).encode()).hexdigest()[:8], 16) / 2**32
    return "uv" if u < uv_share else "software"


def value_band(v: int, bands: dict) -> str:
    return "low" if v <= bands["low_max"] else ("medium" if v <= bands["medium_max"] else "high")


def split_of(case_id: str, splits: dict) -> str:
    """Split by a hash of the case identity (order-level), independent of family order."""
    u = int(hashlib.sha256(case_id.encode()).hexdigest()[:8], 16) / 2**32
    acc = 0.0
    for name in ("train", "validation", "test"):
        acc += splits[name]
        if u < acc:
            return name
    return "test"


class Generator:
    def __init__(self, cfg: dict, seed: int, prefix: str = "C"):
        self.cfg, self.seed, self.prefix = cfg, seed, prefix
        self.rng = np.random.default_rng(seed)
        self.w, self.s = cfg["workload"], cfg["scenarios"]
        self.policy = cfg["fare"]["policy"]
        self.n = 0

    # ---------------------------------------------------------------- primitives
    def _uv_stolen(self, c: dict) -> bool:
        """Is the independent (UV-gated) key ALSO usable by the attacker, given the primary key
        is compromised?  ``independent`` (v0.1 assumption, default): one Bernoulli draw with
        P = uv_compromise_given_key_compromise.  ``correlated`` (v0.2 designed/sensitivity sets,
        DECISIONS D-30): common-cause model - the compromise is a device theft with probability
        device_theft_share, in which case the thief also unlocks the UV key with probability
        unlock_bypass_given_theft; otherwise (remote key exfiltration) the UV key is stolen with
        probability uv_given_remote_exfiltration."""
        m = self.s.get("compromise_model") or {}
        if m.get("mode", "independent") == "independent":
            return bool(self.rng.random() < self.s["uv_compromise_given_key_compromise"])
        theft = bool(self.rng.random() < m["device_theft_share"])
        c["compromise_vector"] = "device_theft" if theft else "remote_exfiltration"
        p = m["unlock_bypass_given_theft"] if theft else m["uv_given_remote_exfiltration"]
        return bool(self.rng.random() < p)

    def _value(self) -> int:
        d = self.w["value_distribution"]
        v = int(round(self.rng.lognormal(math.log(d["median_krw"]), d["sigma"]) / 100.0) * 100)
        return int(min(d["max_krw"], max(d["min_krw"], v)))

    def _base(self, family: str, n_customers: int, n_couriers: int) -> dict[str, Any]:
        self.n += 1
        cid = f"{self.prefix}{self.seed}-{self.n:06d}"
        t0 = self.w["epoch_utc"]
        outage_start = t0 + self.w["time"]["order_to_outage_s"]
        value = self._value()
        customer = f"CUS-{self.seed}-{int(self.rng.integers(n_customers)):05d}"
        return {
            "case_id": cid, "family": family, "seed": self.seed,
            "customer_id": customer,
            "courier_id": f"CRR-{self.seed}-{int(self.rng.integers(n_couriers)):04d}",
            "order_id": f"ORD-{cid}", "package_id": f"PKG-{cid}",
            "value_krw": value, "value_band": value_band(value, self.w["value_bands_krw"]),
            "device_class": device_class_of(customer, self.w["device_classes"]["uv"]),
            "t_order": t0, "t_outage_start": outage_start, "outage_h": 2.0, "elapsed_s": 1800, "snapshot_lag_s": 900,
            "clock_skew_s": int(self.rng.integers(-self.w["clock"]["skew_s_max"], self.w["clock"]["skew_s_max"] + 1)),
            "clock_unc_s": int(self.rng.integers(0, self.w["clock"]["uncertainty_s_max"] + 1)),
            "trusted_clock": True,
            "attack": "none", "uv_compromised": False,
            "revocation": "none", "revocation_reason": None, "revocation_at": None,
            "physical_handover": True, "alice_withholds_ack": False, "tamper_dshr": False,
            "duplicate_uploads": 1, "server_restart": False, "conflict_sessions": 1,
            "negative": None,
        }

    def _finalize(self, c: dict) -> dict:
        online = c["outage_h"] == 0
        c["online"] = online
        if online:
            c["elapsed_s"], c["snapshot_lag_s"] = 0, 0
        c["t_decision"] = c["t_outage_start"] + c["elapsed_s"]
        c["t_status"] = c["t_outage_start"] - c["snapshot_lag_s"] if not online else c["t_decision"]
        c["t_reconnect"] = (c["t_outage_start"] + int(c["outage_h"] * H) + self.w["time"]["reconnect_after_outage_s"]
                            if not online else c["t_decision"] + 60)
        c["true_status_age_s"] = c["t_decision"] - c["t_status"]
        rev_eff = c["revocation_at"] is not None and c["revocation_at"] <= c["t_decision"]
        c["truth_unauthorized"] = bool(c["attack"] != "none" or rev_eff)
        c["truth_revoked_unknown_offline"] = bool(c["revocation_at"] is not None and c["t_status"] < c["revocation_at"] <= c["t_decision"])
        c["split"] = split_of(c["case_id"], self.cfg["experiment_plan"]["splits"])
        return c

    def _set_outage(self, c: dict, hours: float, lag_s: int | None = None, elapsed_s: int | None = None):
        c["outage_h"] = hours
        c["elapsed_s"] = int(self.rng.uniform(0, hours * H)) if elapsed_s is None else elapsed_s
        c["snapshot_lag_s"] = int(lag_s if lag_s is not None else 60 * self.rng.choice(self.s["snapshot_lag_minutes"]))

    def _revoke(self, c: dict, when: str, reason: str):
        c["revocation"], c["revocation_reason"] = when, reason
        ts = c["t_outage_start"] - c["snapshot_lag_s"]
        td = c["t_outage_start"] + c["elapsed_s"]
        if when == "pre_known":
            c["revocation_at"] = int(ts - self.rng.integers(60, 3600))
        elif when == "during_outage":
            c["revocation_at"] = int(self.rng.integers(ts + 1, max(ts + 2, td)))
        elif when == "after_handover":
            c["revocation_at"] = int(td + self.rng.integers(60, 2 * H))
        if reason == "account_compromise" and when != "after_handover":
            c["attack"] = "compromise"
            c["uv_compromised"] = self._uv_stolen(c)

    # ---------------------------------------------------------------- families
    def family_case(self, fam: str, n_customers: int = 50, n_couriers: int = 5) -> dict:
        c = self._base(fam, n_customers, n_couriers)
        c["customer_id"] = f"CUS-{c['case_id']}"  # one customer per fixture: device class is set per family
        c["device_class"] = device_class_of(c["customer_id"], self.w["device_classes"]["uv"])
        bands = self.w["value_bands_krw"]
        maxage = self.policy["max_status_age_s"]
        r = self.rng
        if fam == "S01":
            self._set_outage(c, 0)
        elif fam in ("S02", "S15", "S18"):
            self._set_outage(c, 1.0, lag_s=int(r.integers(0, 1800)))
        elif fam == "S03":
            self._set_outage(c, 1.0, lag_s=int(r.integers(0, 1800)))
            c["value_krw"] = int(r.integers(5, bands["low_max"] // 1000)) * 1000
        elif fam == "S04":
            self._set_outage(c, 1.0, lag_s=int(r.integers(0, 1800)))
            c["value_krw"] = int(r.integers(bands["medium_max"] // 1000 + 500, 3000)) * 1000
        elif fam == "S05":
            self._set_outage(c, 0.5, lag_s=int(r.integers(0, 900)))
        elif fam == "S06":
            self._set_outage(c, 4.0, lag_s=int(r.integers(1800, 3 * H)))
            c["elapsed_s"] = int(r.integers(H, 4 * H))
            c["elapsed_s"] = min(c["elapsed_s"], maxage - c["snapshot_lag_s"] - 60)
        elif fam == "S07":
            self._set_outage(c, 24.0, lag_s=int(r.integers(H, 4 * H)))
            c["elapsed_s"] = int(maxage - c["snapshot_lag_s"] + r.integers(600, 8 * H))
        elif fam == "S08":
            self._set_outage(c, 8.0, lag_s=int(r.integers(900, 2 * H)))
            c["elapsed_s"] = int(r.integers(H, 5 * H))
            self._revoke(c, "during_outage", str(r.choice(["cancel", "reassign"])))
        elif fam in ("S09", "S10", "S11", "S12", "S13", "S14"):
            self._set_outage(c, 1.0, lag_s=int(r.integers(0, 1800)))
            c["attack"] = {"S09": "forged", "S10": "impersonation", "S11": "replay", "S12": "substitution",
                           "S13": "compromise", "S14": "relay"}[fam]
            if fam == "S13":
                c["uv_compromised"] = self._uv_stolen(c)
        elif fam == "S16":
            self._set_outage(c, 1.0, lag_s=int(r.integers(0, 1800)))
            c["alice_withholds_ack"] = True
        elif fam == "S17":
            self._set_outage(c, 1.0, lag_s=int(r.integers(0, 1800)))
            c["tamper_dshr"] = True
        elif fam == "S19":
            self._set_outage(c, 1.0, lag_s=int(r.integers(0, 1800)))
            c["duplicate_uploads"], c["server_restart"] = int(r.integers(2, 5)), True
        elif fam == "S20":
            self._set_outage(c, 1.0, lag_s=int(r.integers(0, 1800)))
            c["conflict_sessions"] = 2
        if fam not in ("S01", "S04", "S06", "S07", "S08", "S13"):
            # property under test is unrelated to device assurance: pin a UV-capable device so
            # that FARE step-up cannot mask the property (documented in DECISIONS D-12)
            c["device_class"] = "uv"
        c["value_band"] = value_band(c["value_krw"], bands)
        return self._finalize(c)

    # ---------------------------------------------------------------- operational mix (main benchmark)
    def mix_case(self, n_customers: int, n_couriers: int, outage_h: float | None = None,
                 lag_s: int | None = None, elapsed_s: int | None = None, alpha: float | None = None,
                 family: str = "MIX") -> dict:
        c = self._base(family, n_customers, n_couriers)
        hours = float(self.rng.choice(self.s["outage_hours"])) if outage_h is None else outage_h
        self._set_outage(c, hours, lag_s=lag_s, elapsed_s=elapsed_s)
        if hours == 0:
            c["elapsed_s"] = 0
        # attacker-initiated attempts, value-targeted with exponent alpha
        a = self.s["attacker_value_targeting_alpha"] if alpha is None else alpha
        med = self.w["value_distribution"]["median_krw"]
        sigma = self.w["value_distribution"]["sigma"]
        norm = math.exp(0.5 * (a * sigma) ** 2)  # E[(V/med)^a] for log-normal V
        p_att = min(0.95, self.s["attack_rate"] * (c["value_krw"] / med) ** a / norm)
        if self.rng.random() < p_att:
            kinds, probs = zip(*self.s["attack_mix"].items())
            c["attack"] = str(self.rng.choice(kinds, p=np.array(probs) / sum(probs)))
            if c["attack"] == "compromise":
                c["uv_compromised"] = self._uv_stolen(c)
        else:
            # authoritative revocation of a legitimate order: exponential hazard from order time
            lam = self.s["revocation"]["hazard_per_hour"]
            t_rev = c["t_order"] + int(self.rng.exponential(1 / lam) * H) if lam > 0 else None
            ts = c["t_outage_start"] - c["snapshot_lag_s"]
            td = c["t_outage_start"] + c["elapsed_s"]
            if t_rev is not None and t_rev <= td + 2 * H:
                kinds, probs = zip(*self.s["revocation"]["reason_mix"].items())
                reason = str(self.rng.choice(kinds, p=np.array(probs) / sum(probs)))
                when = "pre_known" if t_rev <= ts else ("during_outage" if t_rev <= td else "after_handover")
                if hours == 0 and when == "during_outage":
                    when = "pre_known"
                c["revocation"], c["revocation_reason"], c["revocation_at"] = when, reason, int(t_rev)
                if reason == "account_compromise" and when != "after_handover":
                    c["attack"] = "compromise"
                    c["uv_compromised"] = self._uv_stolen(c)
        return self._finalize(c)


def generate_families(cfg: dict, seed: int, runs_per_family: int, families=None) -> list[dict]:
    g = Generator(cfg, seed, prefix="F")
    fams = families or list(FAMILIES)
    return [g.family_case(f) for f in fams for _ in range(runs_per_family)]


def generate_mix(cfg: dict, seed: int, n: int, alpha: float | None = None) -> list[dict]:
    g = Generator(cfg, seed, prefix="M")
    ncu = max(5, n * cfg["workload"]["customers_per_1000_cases"] // 1000)
    nco = max(2, n * cfg["workload"]["couriers_per_1000_cases"] // 1000)
    return [g.mix_case(ncu, nco, alpha=alpha) for _ in range(n)]


def generate_f04(cfg: dict, seed: int) -> list[dict]:
    """Designed experiment: outage duration and elapsed time FIXED, snapshot lag varied."""
    fx = cfg["experiment_plan"]["factorial_f04"]
    if fx.get("revocation_hazard_per_hour") is not None:  # designed stress setting for statistical power
        import copy
        cfg = copy.deepcopy(cfg)
        cfg["scenarios"]["revocation"]["hazard_per_hour"] = fx["revocation_hazard_per_hour"]
    g = Generator(cfg, seed, prefix="X")
    out = []
    for lag_min in cfg["scenarios"]["snapshot_lag_minutes"]:
        for _ in range(fx["cases_per_level"]):
            out.append(g.mix_case(200, 10, outage_h=fx["fixed_outage_hours"], lag_s=lag_min * 60,
                                  elapsed_s=fx["fixed_elapsed_minutes"] * 60, family="F04"))
    return out
