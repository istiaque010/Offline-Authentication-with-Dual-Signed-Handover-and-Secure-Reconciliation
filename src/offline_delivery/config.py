"""YAML configuration loading and validation."""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = ROOT / "config"
CONFIG_FILES = ("workload", "scenarios", "crypto", "qr", "fare", "baselines", "experiment_plan", "plotting")


class ConfigError(ValueError):
    pass


def _load(path: Path) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a mapping")
    return data


def load_config(default_path: str | Path | None = None, overrides: dict | None = None) -> dict[str, Any]:
    """Load config/default.yaml plus the component files it references."""
    default_path = Path(default_path) if default_path else CONFIG_DIR / "default.yaml"
    base = _load(default_path)
    cfg: dict[str, Any] = {"default": base}
    cdir = default_path.parent
    for name in CONFIG_FILES:
        p = cdir / f"{name}.yaml"
        if p.exists():
            cfg[name] = _load(p)
    if overrides:
        cfg = deep_merge(cfg, overrides)
    validate_config(cfg)
    return cfg


def deep_merge(a: dict, b: dict) -> dict:
    out = copy.deepcopy(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def validate_weights(w: dict[str, float]) -> None:
    keys = {"freshness", "value", "device", "context"}
    if set(w) - {"stale_value"} != keys:  # stale_value (staleness x value, v0.2) is optional
        raise ConfigError(f"FARE weights must have keys {sorted(keys)} (+ optional stale_value)")
    if any((not isinstance(x, int | float)) or x < 0 for x in w.values()):
        raise ConfigError("FARE weights must be non-negative numbers")
    if abs(sum(w.values()) - 1.0) > 1e-9:
        raise ConfigError(f"FARE weights must sum to 1 (got {sum(w.values())})")


def validate_policy_limits(p: dict[str, Any]) -> None:
    required = ["max_status_age_s", "max_clock_skew_s", "oac_validity_s", "challenge_lifetime_s",
                "handover_time_tolerance_s", "allowed_operations"]
    missing = [k for k in required if p.get(k) is None]
    if missing:
        raise ConfigError(f"signed policy is missing mandatory limits: {missing}")
    for k in required[:-1]:
        if not isinstance(p[k], int) or p[k] <= 0:
            raise ConfigError(f"policy limit {k} must be a positive integer (seconds)")


def validate_fare(f: dict[str, Any]) -> None:
    validate_weights(f["weights"])
    t = f["thresholds"]
    if not 0 <= t["step_up"] <= t["defer"] <= 1.0 + 1e-12:
        raise ConfigError("FARE thresholds must satisfy 0 <= step_up <= defer <= 1")
    validate_policy_limits(f["policy"])
    vb = f["normalization"]["value_krw"]
    if not 0 < vb["low"] < vb["high"]:
        raise ConfigError("value normalization requires 0 < low < high")


def validate_config(cfg: dict[str, Any]) -> None:
    if "fare" in cfg:
        validate_fare(cfg["fare"])
    w = cfg.get("workload")
    if w:
        bands = w["value_bands_krw"]
        if not bands["low_max"] < bands["medium_max"]:
            raise ConfigError("value bands must be increasing")
    q = cfg.get("qr")
    if q:
        if q["ecc"] not in ("L", "M", "Q", "H"):
            raise ConfigError("QR ECC must be one of L/M/Q/H")
        if q["encoding"] not in ("base45", "base64url"):
            raise ConfigError("QR text encoding must be base45 or base64url")


def config_hash(cfg: dict[str, Any]) -> str:
    blob = yaml.safe_dump(cfg, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()


def file_hashes(paths: list[Path]) -> dict[str, str]:
    return {str(p.relative_to(ROOT)) if p.is_relative_to(ROOT) else str(p): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in paths if p.exists()}
