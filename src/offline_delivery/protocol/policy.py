"""Signed offline policy (Pi_i), status snapshots and courier assignments."""
from __future__ import annotations

from typing import Any

from ..constants import DOMAIN_ASSIGNMENT, DOMAIN_POLICY, DOMAIN_STATUS, PROTOCOL_VERSION, Reason
from ..crypto.keys import KeyPair
from .messages import ProtocolError, open_sealed, require, seal

PERMILLE = 1000


def policy_body(fare_cfg: dict[str, Any], policy_id: str, version: int,
                max_status_age_s: int | None = None) -> dict[str, Any]:
    """Build the signed policy body. Floats are converted to integer per-mille so the
    signed bytes are canonical (no floats in the CBOR profile)."""
    p = fare_cfg["policy"]
    w = fare_cfg["weights"]
    wi = {k: int(round(v * PERMILLE)) for k, v in w.items()}
    drift = PERMILLE - sum(wi.values())  # keep exact sum after rounding
    wi[max(wi, key=wi.get)] += drift
    n = fare_cfg["normalization"]
    body = {
        "v": PROTOCOL_VERSION,
        "policy_id": policy_id,
        "version": version,
        "max_status_age_s": int(max_status_age_s or p["max_status_age_s"]),
        "max_clock_skew_s": int(p["max_clock_skew_s"]),
        "oac_validity_s": int(p["oac_validity_s"]),
        "challenge_lifetime_s": int(p["challenge_lifetime_s"]),
        "handover_time_tolerance_s": int(p["handover_time_tolerance_s"]),
        "allowed_operations": list(p["allowed_operations"]),
        "require_step_up_min_value_krw": int(p.get("require_step_up_min_value_krw") or 0),
        "fare": {
            "weights_pm": wi,
            "step_up_pm": int(round(fare_cfg["thresholds"]["step_up"] * PERMILLE)),
            "defer_pm": int(round(fare_cfg["thresholds"]["defer"] * PERMILLE)),
            "value_low_krw": int(n["value_krw"]["low"]),
            "value_high_krw": int(n["value_krw"]["high"]),
            "device_risk_pm": {k: int(round(v * PERMILLE)) for k, v in n["device_risk"].items()},
            "context_failed_attempts_cap": int(n["context"]["failed_attempts_cap"]),
        },
    }
    floor = p.get("assurance_floor", "none")
    if floor != "none":  # omitted when unset so v0.1/v0.2 signed policies stay byte-identical (D-35)
        body["assurance_floor"] = floor
    return body


def sign_policy(server: KeyPair, body: dict[str, Any]) -> dict[str, bytes]:
    return seal(server, DOMAIN_POLICY, body)


def open_policy(server_pk: bytes, blob: Any) -> dict[str, Any]:
    body = open_sealed(server_pk, DOMAIN_POLICY, blob, Reason.BAD_ISSUER_SIGNATURE)
    require(body, {"policy_id": str, "version": int, "max_status_age_s": int, "fare": dict})
    return body


def sign_status(server: KeyPair, snapshot_id: str, order_id: str, package_id: str, status: str,
                seq: int, t_status: int) -> dict[str, bytes]:
    return seal(server, DOMAIN_STATUS, {
        "v": PROTOCOL_VERSION, "snapshot_id": snapshot_id, "order_id": order_id, "package_id": package_id,
        "status": status, "seq": seq, "t_status": t_status, "provenance": "server-sync",
    })


def open_status(server_pk: bytes, blob: Any) -> dict[str, Any]:
    body = open_sealed(server_pk, DOMAIN_STATUS, blob, Reason.STATUS_BAD_SIGNATURE)
    require(body, {"package_id": str, "status": str, "seq": int, "t_status": int})
    if body["status"] not in ("ACTIVE", "REVOKED"):
        raise ProtocolError(Reason.SCHEMA_INVALID, "unknown status")
    return body


def sign_assignment(server: KeyPair, body: dict[str, Any]) -> dict[str, bytes]:
    return seal(server, DOMAIN_ASSIGNMENT, body)


def open_assignment(server_pk: bytes, blob: Any) -> dict[str, Any]:
    body = open_sealed(server_pk, DOMAIN_ASSIGNMENT, blob, Reason.BAD_ISSUER_SIGNATURE)
    require(body, {"assignment_id": str, "order_id": str, "package_id": str, "courier_pk": bytes,
                   "recipient_pk": bytes, "issued_at": int, "valid_until": int})
    return body
