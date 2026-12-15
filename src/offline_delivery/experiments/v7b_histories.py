"""Event-history generator for stage v7b. It imports nothing from the reconciliation code.

``signed_time`` is what the courier's record will claim. It is removed by :func:`oracle_view`, because the oracle
judges true time only. Times are integer seconds of true simulator time.
"""
from __future__ import annotations

from typing import Any

import numpy as np

H = 3600
T0 = 1_000_000
DELAYS_H = {"B01": 0, "B02": 1, "B03": 24, "B04": 72}


def _session(label: str, tau: int | None, signed: int, ack: str = "valid", physical: bool = True,
             altered: bool = False, agreed: bool = False) -> dict[str, Any]:
    return {"session": label, "physical_handover": physical, "handover_time": tau if physical else None,
            "recipient_ack": ack, "evidence_altered": altered, "agreed_false_record": agreed, "signed_time": signed}


def _honest(rng, tau: int, skew: int) -> dict:
    return _session("s1", tau, tau + skew)


def history(stratum: str, i: int, rng: np.random.Generator, plan: dict) -> dict:
    s = T0
    tau = s + int(rng.integers(600, 8 * H))
    skew_bound = plan["declared_skew_s"]
    skew = int(rng.integers(-skew_bound, skew_bound + 1))
    r: int | None = None
    sessions = [_honest(rng, tau, skew)]
    u = tau + H
    uploads = None
    if stratum in DELAYS_H:
        u = tau + 120 + DELAYS_H[stratum] * H
        r = s + int(rng.exponential(1 / plan["revocation_hazard_per_h"]) * H)
        r = r if r <= u else None
    elif stratum == "B05":     # revoked before the courier's last status
        r = s - int(rng.integers(60, 4 * H))
    elif stratum == "B06":     # revoked after the last status and clearly before the true handover
        r = int(rng.integers(s + 1, tau - skew_bound))
    elif stratum == "B07":     # revoked clearly after the true handover and before the upload
        u = tau + 24 * H
        r = int(rng.integers(tau + skew_bound + 1, u))
    elif stratum == "B08":     # boundary: revocation inside the declared clock skew around the true handover
        if i % 10 == 0:
            skew, r = 0, tau
            sessions = [_honest(rng, tau, 0)]
        else:
            r = tau + int(rng.integers(-skew_bound, skew_bound + 1))
    elif stratum == "B09":     # clock skew beyond the declared bound but inside the recipient's tolerance
        skew = int(rng.integers(skew_bound + 1, plan["recipient_tolerance_s"] + 1)) * int(rng.choice([-1, 1]))
        sessions = [_honest(rng, tau, skew)]
        r = tau + int(rng.integers(-plan["recipient_tolerance_s"], plan["recipient_tolerance_s"] + 1))
    elif stratum in ("B10", "B11"):
        gap = int(rng.integers(60, H))
        tau2 = tau + gap
        sessions = [_session("s1", tau, tau + skew), _session("s2", tau2, tau2 + int(rng.integers(-skew_bound, skew_bound + 1)))]
        u = tau2 + H
        first, second = ("s1", "s2") if stratum == "B10" else ("s2", "s1")
        uploads = [{"session": first, "time": u}, {"session": second, "time": u + 60}]
    elif stratum == "B12":     # four sessions submitted concurrently
        taus = sorted(tau + int(x) for x in rng.integers(0, H, 4))
        taus = [t + j for j, t in enumerate(taus)]
        sessions = [_session(f"s{j + 1}", t, t + int(rng.integers(-skew_bound, skew_bound + 1))) for j, t in enumerate(taus)]
        u = taus[-1] + H
        uploads = [{"session": x["session"], "time": u} for x in sessions]
    elif stratum == "B13":     # duplicates interleaved with other packages
        k = 2 if i % 2 == 0 else 5
        uploads = [{"session": "s1", "time": u + j} for j in range(k)]
    elif stratum == "B14":     # dishonest courier
        kind = i % 4
        if kind == 0:          # backdates inside the recipient's tolerance, across a revocation
            g = int(rng.integers(30, 291))
            r = tau - g
            sessions = [_session("s1", tau, r - 1)]
        elif kind == 1:        # backdates beyond the tolerance: the recipient device refuses to acknowledge
            g = int(rng.integers(310, 3601))
            r = tau - g + 1
            sessions = [_session("s1", tau, tau - g, ack="withheld")]
        elif kind == 2:        # fabricated claim: no handover happened and the acknowledgment is forged
            sessions = [_session("s1", None, tau, ack="forged", physical=False)]
        else:                  # record altered after it was acknowledged
            sessions = [_session("s1", tau, tau + skew, altered=True)]
    elif stratum == "B15":     # what evidence cannot resolve
        if i % 2 == 0:
            sessions = [_session("s1", tau, tau + skew, ack="withheld")]
        else:
            sessions = [_session("s1", None, tau, physical=False, agreed=True)]
    else:
        raise ValueError(stratum)
    if uploads is None:
        uploads = [{"session": "s1", "time": u}]
    return {"history_id": f"{stratum}-{i:05d}", "stratum": stratum, "status_time": s, "revocation_time": r,
            "sessions": sessions, "uploads": uploads}


def generate(stratum: str, seed: int, n: int, plan: dict) -> list[dict]:
    rng = np.random.default_rng(seed)
    return [history(stratum, i, rng, plan) for i in range(n)]


def oracle_view(h: dict) -> dict:
    """What the oracle may see: true events only."""
    return {"history_id": h["history_id"], "status_time": h["status_time"], "revocation_time": h["revocation_time"],
            "sessions": [{k: v for k, v in x.items() if k != "signed_time"} for x in h["sessions"]],
            "uploads": h["uploads"]}
