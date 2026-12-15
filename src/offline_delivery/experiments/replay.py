"""Decision replay for threshold / weight / limit sweeps.

The full protocol is executed once per (case, system). Bob records the outcome of the
mandatory checks, the FARE inputs, and - via a measurement-only probe challenge that
requests independent assurance - whether the presenter can produce (a) a valid recipient
signature and (b) a valid UV signature. Any alternative policy configuration is then
evaluated by re-applying Algorithm 1's decision logic to these MEASURED outcomes.
Correctness is checked by ``validate_replay``: replaying the configuration that was
actually executed must reproduce every recorded decision exactly.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from ..protocol import fare

AUTH, REJ, DEF = 0, 1, 2
CODE = {"AUTHORIZED": AUTH, "REJECTED": REJ, "DEFERRED": DEF}
NAME = {v: k for k, v in CODE.items()}


@dataclass
class ProposedParams:
    weights: tuple[float, ...]   # freshness, value, device, context[, stale_value]
    step_up: float
    defer: float
    max_age_s: int
    step_up_floor_krw: int = 500000
    step_up_enabled: bool = True
    assurance_floor: str = "none"   # v0.3 signed floor (D-35)
    extra: dict = field(default_factory=dict)


def feature_matrix(df: pd.DataFrame, cfg: dict, max_age_s: int) -> np.ndarray:
    n = cfg["fare"]["normalization"]
    dev = np.where(df["has_uv"].fillna(False).to_numpy(bool), n["device_risk"]["uv"], n["device_risk"]["software"])
    return fare.normalize_vec(df["status_age_s"].fillna(0).to_numpy(float), df["value_krw"].to_numpy(float), dev,
                              df["failed_attempts"].fillna(0).to_numpy(float), df["clock_unc_s"].to_numpy(float),
                              max_age_s, n["value_krw"]["low"], n["value_krw"]["high"],
                              n["context"]["failed_attempts_cap"], cfg["fare"]["policy"]["max_clock_skew_s"])


class Replayer:
    def __init__(self, df: pd.DataFrame, cfg: dict):
        self.df, self.cfg = df.reset_index(drop=True), cfg
        pre = df["pre_decision"].fillna("NONE").to_numpy()
        self.pre = np.full(len(df), -1, np.int8)
        self.pre[pre == "REJECTED"] = REJ
        self.pre[pre == "DEFERRED"] = DEF
        self.pass_ = pre == "PASS"
        self.age = df["status_age_s"].fillna(0).to_numpy(float)
        self.online = df["online"].to_numpy(bool)
        self.has_uv = df["has_uv"].fillna(False).to_numpy(bool)
        self.value = df["value_krw"].to_numpy(float)
        self.sig_ok = df["probe_sig_ok"].fillna(False).to_numpy(bool)
        uv = df["probe_uv"].fillna("unavailable").to_numpy()
        self.uv_valid, self.uv_invalid = uv == "valid", uv == "invalid"
        self._X: dict[int, np.ndarray] = {}

    def X(self, max_age_s: int) -> np.ndarray:
        if max_age_s not in self._X:
            self._X[max_age_s] = feature_matrix(self.df, self.cfg, max_age_s)
        return self._X[max_age_s]

    def risk(self, weights, max_age_s: int) -> np.ndarray:
        return fare.risk_vec(self.X(max_age_s), weights)

    def _holder(self, dec: np.ndarray, m: np.ndarray) -> None:
        dec[m & self.sig_ok] = AUTH
        dec[m & ~self.sig_ok] = REJ

    def baseline(self, holder_proof: bool, max_age_s: float | None) -> np.ndarray:
        dec = self.pre.copy()
        m = self.pass_.copy()
        if max_age_s is not None:
            stale = m & (self.age > max_age_s)
            dec[stale] = DEF
            m &= ~stale
        if holder_proof:
            self._holder(dec, m)
        else:
            dec[m] = AUTH
        return dec

    def levels(self, p: ProposedParams, risk: np.ndarray | None = None) -> np.ndarray:
        r = risk if risk is not None else self.risk(p.weights, p.max_age_s)
        return fare.level_vec(r, p.step_up, p.defer, self.value, p.step_up_floor_krw, self.has_uv, p.assurance_floor)

    def proposed(self, p: ProposedParams, risk: np.ndarray | None = None) -> np.ndarray:
        dec = self.pre.copy()
        m = self.pass_.copy()
        stale = m & (self.age > p.max_age_s)
        dec[stale] = DEF
        m &= ~stale
        online = m & self.online
        self._holder(dec, online)
        m &= ~self.online
        lv = self.levels(p, risk)
        dec[m & (lv == 2)] = DEF
        std = m & (lv == 0)
        self._holder(dec, std)
        su = m & (lv == 1)
        if not p.step_up_enabled:
            dec[su] = DEF
            return dec
        dec[su & ~self.has_uv] = DEF
        su &= self.has_uv
        dec[su & ~self.sig_ok] = REJ
        su &= self.sig_ok
        dec[su & self.uv_valid] = AUTH
        dec[su & self.uv_invalid] = REJ
        dec[su & ~self.uv_valid & ~self.uv_invalid] = DEF
        return dec


def ua_ld(dec: np.ndarray, unauth: np.ndarray, offline: np.ndarray) -> tuple[float, float, float]:
    """(UAR, LDSR, deferral) over offline attempts; handover completes iff authorized in
    the operational mix (validated in validate_replay against actual DSHR states)."""
    a = dec == AUTH
    u, l = unauth & offline, ~unauth & offline
    return (a[u].mean() if u.any() else np.nan, a[l].mean() if l.any() else np.nan,
            (dec[offline] == DEF).mean())


def validate_replay(df: pd.DataFrame, decisions: np.ndarray) -> dict:
    actual = df["decision"].map(CODE).to_numpy()
    mism = int((actual != decisions).sum())
    auth_incomplete = int(((df["decision"] == "AUTHORIZED") & (df["handover_state"] != "COMPLETE")).sum())
    return {"n": len(df), "mismatches": mism, "authorized_without_complete_handover": auth_incomplete}
