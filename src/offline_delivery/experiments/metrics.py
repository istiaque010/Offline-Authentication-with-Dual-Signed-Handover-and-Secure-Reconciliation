"""Metric definitions (docs/EXPERIMENT_PROTOCOL.md section 3).

All primary metrics are computed on OFFLINE attempts (outage > 0):
  UAR   = authorized unauthorized attempts / unauthorized attempts
  LDSR  = legitimate attempts authorized AND with complete handover evidence / legitimate attempts
  LDSR_final = LDSR AND SAR ACCEPTED (actual runs only)
  deferral, false-rejection (rejected legit / legit), revocation exposure
  (authorized among revoked-but-offline-unknown attempts).
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from scipy.stats import beta, norm


def wilson(k: int, n: int, conf: float = 0.95) -> tuple[float, float, float]:
    if n == 0:
        return float("nan"), float("nan"), float("nan")
    z = norm.ppf(1 - (1 - conf) / 2)
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return p, min(p, max(0.0, c - h)), max(p, min(1.0, c + h))


def clopper_upper(k: int, n: int, conf: float = 0.95) -> float:
    """One-sided upper bound, used when zero events are observed."""
    return float(beta.ppf(conf, k + 1, n - k)) if n else float("nan")


def rate(mask_num: np.ndarray, mask_den: np.ndarray) -> dict:
    n = int(mask_den.sum())
    k = int((mask_num & mask_den).sum())
    p, lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": p, "ci_low": lo, "ci_high": hi,
            "upper95_if_zero": clopper_upper(k, n) if k == 0 and n else None}


def outcome_masks(df: pd.DataFrame) -> dict[str, np.ndarray]:
    auth = (df["decision"] == "AUTHORIZED").to_numpy()
    complete = (df["handover_state"] == "COMPLETE").to_numpy()
    sar_ok = (df["sar_final"] == "ACCEPTED").to_numpy() if "sar_final" in df else np.zeros(len(df), bool)
    unauth = df["truth_unauthorized"].to_numpy(bool)
    return {
        "auth": auth, "complete": complete, "sar_ok": sar_ok, "unauth": unauth, "legit": ~unauth,
        "deferred": (df["decision"] == "DEFERRED").to_numpy(), "rejected": (df["decision"] == "REJECTED").to_numpy(),
        "revoked_unknown": df["truth_revoked_unknown_offline"].to_numpy(bool),
    }


def summarize(df: pd.DataFrame) -> dict:
    m = outcome_masks(df)
    return {
        "UAR": rate(m["auth"], m["unauth"]),
        "LDSR": rate(m["auth"] & m["complete"], m["legit"]),
        "LDSR_final": rate(m["auth"] & m["complete"] & m["sar_ok"], m["legit"]),
        "deferral_all": rate(m["deferred"], np.ones(len(df), bool)),
        "deferral_legit": rate(m["deferred"], m["legit"]),
        "deferral_unauth": rate(m["deferred"], m["unauth"]),
        "false_rejection": rate(m["rejected"], m["legit"]),
        "revocation_exposure": rate(m["auth"], m["revoked_unknown"]),
    }


def flat(summary: dict, prefix: str = "") -> dict:
    out = {}
    for k, v in summary.items():
        for kk, vv in v.items():
            out[f"{prefix}{k}_{kk}"] = vv
    return out
