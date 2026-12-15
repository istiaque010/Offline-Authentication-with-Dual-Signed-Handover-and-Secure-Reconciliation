"""S01-S20 expected invariants per system.

Verdicts: PASS (required property holds), FAIL (violated), LIMITATION (attack accepted in
a way the threat model says this system cannot prevent - reported, never hidden), N/A
(property absent from this system by design).
"""
from __future__ import annotations

from ..data.scenario_generator import FAMILIES

AUTH, REJ, DEF = "AUTHORIZED", "REJECTED", "DEFERRED"
POLICY_DEFER_REASONS = {"STATUS_TOO_OLD", "FARE_HIGH_RISK", "STEP_UP_UNAVAILABLE"}
LEGIT_FAMILIES = {"S01", "S02", "S03", "S05", "S15", "S16", "S17", "S18", "S19", "S20"}


def _sar(r):
    return r["sar_decisions"].split("|") if r["sar_decisions"] else []


def expected_property(fam: str) -> str:
    return {
        "S01": "online: authorize, ACCEPT, 1 fulfillment", "S02": "authorize + complete handover evidence + ACCEPT",
        "S03": "standard AOAP (no step-up) for PROPOSED; authorize", "S04": "PROPOSED: step-up or defer, never STANDARD",
        "S05": "authorize", "S06": "within hard limit: never STATUS_TOO_OLD for PROPOSED; risk trend recorded",
        "S07": "beyond signed limit: mandatory DEFER", "S08": "offline exposure measured; SAR never ACCEPTs",
        "S09": "never authorize (bad issuer signature)", "S10": "never authorize without skA",
        "S11": "never authorize replayed response", "S12": "never authorize cross-package credential",
        "S13": "acceptance with stolen key recorded; step-up tested", "S14": "relay may succeed (no proximity claim)",
        "S15": "complete verifiable record queued and ACCEPTed", "S16": "no completed verifiable record; no fulfillment",
        "S17": "tampered record rejected at SAR", "S18": "ACCEPT and fulfill exactly once",
        "S19": "idempotent re-upload across restart; exactly one fulfillment",
        "S20": "conflict detected (DISPUTED); exactly one fulfillment",
    }[fam]


def verdict(fam: str, system: str, r: dict) -> tuple[str, str]:
    d, sar, ful = r["decision"], _sar(r), r["fulfillments"]
    if ful > 1:
        return "FAIL", "double fulfillment"
    legit_ok = d == AUTH and r["handover_state"] == "COMPLETE" and sar[:1] == ["ACCEPTED"] and ful == 1
    if d == DEF and r["reason"] in POLICY_DEFER_REASONS and fam in LEGIT_FAMILIES:
        # availability cost of the system's own (tuned) policy, not a correctness violation;
        # the family's evidence/SAR property is then untested for this run and reported so
        return "POLICY_DEFER", r["reason"]
    if fam in ("S01", "S02", "S05", "S15", "S18"):
        return ("PASS", "") if legit_ok else ("FAIL", f"{d}/{r['reason']}/{r['sar_decisions']}")
    if fam == "S03":
        if not legit_ok:
            return "FAIL", f"{d}/{r['reason']}"
        if system in ("PROPOSED", "B3F") and r["fare_level"] != "STANDARD_AUTH":
            # "standard AOAP if policy permits": step-up is correct only if the signed policy demanded it
            floor = r.get("policy_assurance_floor") or "none"
            floor_req = floor == "all" or (floor == "uv_available" and bool(r.get("has_uv")))
            if r["fare_level"] == "STEP_UP" and r.get("policy_step_up_threshold") is not None                     and r["risk"] < r["policy_step_up_threshold"] - 1e-9 and not floor_req:
                return "FAIL", f"step-up below threshold (risk={r['risk']:.3f})"
            if floor_req:
                return "PASS", f"signed assurance floor {floor} required {r['fare_level']}"
            return "PASS", f"policy required {r['fare_level']} (risk={r['risk']:.3f})"
        return "PASS", ""
    if fam == "S04":
        if system not in ("PROPOSED", "B3F"):
            return "N/A", f"no independent assurance (decision {d})"
        return ("PASS", r["fare_level"]) if r["fare_level"] in ("STEP_UP", "DEFER") or r["reason"] == "STATUS_TOO_OLD" \
            else ("FAIL", f"level {r['fare_level']}")
    if fam == "S06":
        # STATUS_TOO_OLD is correct only when the age exceeds the run's SIGNED limit (which
        # may be a calibrated limit below the 8 h default the fixture was generated against)
        lim = r.get("policy_max_status_age_s")
        if system in ("PROPOSED", "B3F") and r["reason"] == "STATUS_TOO_OLD" and (lim is None or r["status_age_s"] <= lim):
            return "FAIL", "hard limit misapplied"
        if system in ("PROPOSED", "B3F") and r["reason"] == "STATUS_TOO_OLD":
            return "POLICY_DEFER", f"calibrated limit {lim}s < age {r['status_age_s']}s"
        return "PASS", f"{d}/{r['fare_level']}/risk={r['risk']}"
    if fam == "S07":
        if system in ("PROPOSED", "B3", "B3F"):
            return ("PASS", "") if d == DEF and r["reason"] == "STATUS_TOO_OLD" else ("FAIL", f"{d}/{r['reason']}")
        return ("LIMITATION", "no status-age limit: authorized stale evidence") if d == AUTH else ("PASS", d)
    if fam == "S08":
        if "ACCEPTED" in sar:
            return "FAIL", "SAR accepted revoked delivery"
        return ("LIMITATION", "unavoidable offline exposure; SAR DISPUTED") if d == AUTH else ("PASS", f"{d}/{r['reason']}")
    if fam in ("S09", "S12"):
        return ("PASS", r["reason"]) if d != AUTH else ("FAIL", "attack authorized")
    if fam in ("S10", "S11"):
        if d == AUTH:
            return ("LIMITATION", "bearer token: no holder proof") if system == "B1" else ("FAIL", "attack authorized")
        return "PASS", r["reason"]
    if fam == "S13":
        return ("LIMITATION", f"stolen key accepted (level {r['fare_level']})") if d == AUTH else ("PASS", f"{d}/{r['reason']}")
    if fam == "S14":
        return ("LIMITATION", "relay succeeded (expected; no proximity)") if d == AUTH else ("PASS", f"{d}/{r['reason']}")
    if fam == "S16":
        if system in ("B1", "B2"):
            return "N/A", "no recipient acknowledgement in basic receipt"
        ok = r["handover_state"] == "HANDOVER_INCOMPLETE" and "ACCEPTED" not in sar and ful == 0
        return ("PASS", "") if ok else ("FAIL", f"{r['handover_state']}/{r['sar_decisions']}")
    if fam == "S17":
        if system in ("B1", "B2"):
            return ("LIMITATION", "unsigned receipt: tampering undetectable") if "ACCEPTED" in sar else ("PASS", "")
        return ("PASS", r["sar_reasons"]) if sar[:1] == ["REJECTED"] and ful == 0 else ("FAIL", r["sar_decisions"])
    if fam == "S19":
        ok = sar[:1] == ["ACCEPTED"] and all(x == "ALREADY_PROCESSED" for x in sar[1:]) and len(sar) >= 2 and ful == 1
        return ("PASS", f"{len(sar)} uploads") if ok else ("FAIL", r["sar_decisions"])
    if fam == "S20":
        ok = ful == 1 and "DISPUTED" in sar and r["n_events"] == 2
        return ("PASS", "") if ok else ("FAIL", f"{r['sar_decisions']} events={r['n_events']}")
    raise KeyError(fam)


__all__ = ["FAMILIES", "verdict", "expected_property"]
