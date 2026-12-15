"""FARE: Freshness-Aware Risk Engine (runs only AFTER mandatory policy checks pass).

R = w_f*f + w_v*v + w_d*d + w_c*c + w_fv*(f*v), weights >= 0, sum = 1 (Eq. 6 of the proposal,
plus the v0.2 staleness-x-value interaction, DECISIONS D-28; w_fv = 0 reproduces v0.1).
  f = min(1, status_age / max_status_age)                       (staleness)
  v = clip(ln(value/low) / ln(high/low), 0, 1)                  (package value)
  d = device_risk[device_class]                                 (device assurance)
  c = 0.5*min(1, failed_attempts/cap) + 0.5*min(1, clock_uncertainty/max_skew)
R is a policy score, NOT a calibrated attack probability.
Levels: R >= defer -> DEFER; R >= step_up -> STEP_UP (independent assurance); else STANDARD.
Signed floors (mandatory, not score-based) can only raise STANDARD to STEP_UP: the high-value
floor and, from v0.3, ``assurance_floor`` (D-35): ``uv_available`` - every recipient that has an
independent UV key must use it; ``all`` - every offline delivery needs it (no UV -> deferred).
FARE can only make a decision stricter; it never overrides a mandatory check.
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass

import numpy as np

from ..constants import FareLevel

FEATURES = ("freshness", "value", "device", "context", "stale_value")


@dataclass
class FareInputs:
    status_age_s: int
    value_krw: int
    device_class: str
    failed_attempts: int
    clock_uncertainty_s: int
    has_uv: bool | None = None   # recipient has an independent UV key (None -> device_class == "uv")


@dataclass
class FareResult:
    level: FareLevel
    risk: float
    f: float
    v: float
    d: float
    c: float
    fv: float = 0.0

    def as_dict(self):
        out = asdict(self)
        out["level"] = self.level.value
        return out


def normalize(x: FareInputs, max_status_age_s: int, fare_pol: dict) -> tuple[float, float, float, float]:
    f = min(1.0, max(0, x.status_age_s) / max_status_age_s)
    lo, hi = fare_pol["value_low_krw"], fare_pol["value_high_krw"]
    v = min(1.0, max(0.0, math.log(max(x.value_krw, 1) / lo) / math.log(hi / lo)))
    d = fare_pol["device_risk_pm"].get(x.device_class, 1000) / 1000.0
    cap = fare_pol["context_failed_attempts_cap"]
    c = 0.5 * min(1.0, x.failed_attempts / cap) + 0.5 * min(1.0, x.clock_uncertainty_s / fare_pol["_max_skew"])
    return f, v, d, c


def evaluate(x: FareInputs, policy: dict) -> FareResult:
    fp = dict(policy["fare"])
    fp["_max_skew"] = policy["max_clock_skew_s"]
    f, v, d, c = normalize(x, policy["max_status_age_s"], fp)
    w = fp["weights_pm"]
    r = (w["freshness"] * f + w["value"] * v + w["device"] * d + w["context"] * c + w.get("stale_value", 0) * f * v) / 1000.0
    level = level_for(r, fp["step_up_pm"] / 1000.0, fp["defer_pm"] / 1000.0)
    floor = policy.get("require_step_up_min_value_krw") or 0
    if level == FareLevel.STANDARD and floor and x.value_krw >= floor:
        level = FareLevel.STEP_UP  # signed evidence requirement (mandatory, not score-based)
    if level == FareLevel.STANDARD and floor_applies(policy.get("assurance_floor", "none"),
                                                      x.device_class == "uv" if x.has_uv is None else x.has_uv):
        level = FareLevel.STEP_UP
    return FareResult(level, r, f, v, d, c, f * v)


ASSURANCE_FLOORS = ("none", "uv_available", "all")


def floor_applies(rule: str, has_uv):
    """Does the signed assurance floor force independent assurance? (scalar or array ``has_uv``)"""
    if rule not in ASSURANCE_FLOORS:
        raise ValueError(f"unknown assurance_floor {rule!r}")
    if rule == "all":
        return np.ones_like(has_uv, bool) if isinstance(has_uv, np.ndarray) else True
    return has_uv if rule == "uv_available" else (np.zeros_like(has_uv, bool) if isinstance(has_uv, np.ndarray) else False)


def level_for(r: float, step_up: float, defer: float) -> FareLevel:
    # small epsilon so per-mille integer thresholds behave identically in scalar & vector code
    if r >= defer - 1e-12:
        return FareLevel.DEFER
    if r >= step_up - 1e-12:
        return FareLevel.STEP_UP
    return FareLevel.STANDARD


# ---------- vectorised version used for calibration / decision replay ----------

def normalize_vec(age_s, value_krw, device_risk, failed, clock_unc, max_age_s, value_lo, value_hi, cap, max_skew):
    f = np.minimum(1.0, np.maximum(0, age_s) / max_age_s)
    v = np.clip(np.log(np.maximum(value_krw, 1) / value_lo) / math.log(value_hi / value_lo), 0, 1)
    c = 0.5 * np.minimum(1.0, failed / cap) + 0.5 * np.minimum(1.0, clock_unc / max_skew)
    return np.stack([f, v, np.asarray(device_risk, float), c, f * v], axis=1)


def pad_weights(weights) -> np.ndarray:
    """4-weight (v0.1) vectors get w_fv = 0."""
    w = np.zeros(len(FEATURES))
    w[:len(weights)] = np.asarray(weights, float)
    return w


def risk_vec(X: np.ndarray, weights) -> np.ndarray:
    return X @ pad_weights(weights)


def level_vec(r: np.ndarray, step_up: float, defer: float, value_krw=None, step_up_floor_krw: int = 0,
              has_uv=None, assurance_floor: str = "none") -> np.ndarray:
    """0 = STANDARD, 1 = STEP_UP, 2 = DEFER (mirrors ``evaluate``)."""
    out = np.zeros(r.shape, dtype=np.int8)
    out[r >= step_up - 1e-12] = 1
    out[r >= defer - 1e-12] = 2
    if step_up_floor_krw and value_krw is not None:
        out[(out == 0) & (np.asarray(value_krw) >= step_up_floor_krw)] = 1
    if assurance_floor != "none":
        out[(out == 0) & floor_applies(assurance_floor, np.asarray(has_uv, bool))] = 1
    return out
