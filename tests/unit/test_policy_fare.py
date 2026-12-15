import copy

import numpy as np
import pytest

from offline_delivery.config import ConfigError, deep_merge, validate_config
from offline_delivery.constants import FareLevel
from offline_delivery.protocol import fare
from offline_delivery.protocol.policy import policy_body


@pytest.mark.parametrize("w", [
    {"freshness": 0.5, "value": 0.5, "device": 0.5, "context": 0.0},   # sum != 1
    {"freshness": -0.1, "value": 0.5, "device": 0.5, "context": 0.1},  # negative
    {"freshness": 1.0},                                                # missing factors
])
def test_config_rejects_bad_weights(cfg, w):
    bad = copy.deepcopy(cfg)
    bad["fare"]["weights"] = w
    with pytest.raises(ConfigError):
        validate_config(bad)


def test_config_rejects_missing_policy_limit(cfg):
    bad = copy.deepcopy(cfg)
    del bad["fare"]["policy"]["max_status_age_s"]
    with pytest.raises(ConfigError):
        validate_config(bad)


def test_config_rejects_bad_thresholds(cfg):
    with pytest.raises(ConfigError):
        validate_config(deep_merge(cfg, {"fare": {"thresholds": {"step_up": 0.9, "defer": 0.2}}}))


def test_policy_weights_permille_exact(cfg):
    assert sum(policy_body(cfg["fare"], "P", 1)["fare"]["weights_pm"].values()) == 1000


def _pol(cfg, **thr):
    return policy_body(deep_merge(cfg["fare"], {"thresholds": thr}) if thr else cfg["fare"], "P", 1)


def test_risk_monotone_in_staleness(cfg):
    pol = _pol(cfg)
    risks = [fare.evaluate(fare.FareInputs(age, 30000, "software", 0, 0), pol).risk for age in (0, 3600, 14400, 28800)]
    assert risks == sorted(risks)


def test_value_floor_is_mandatory_step_up(cfg):
    pol = _pol(cfg, step_up=1.0, defer=1.0)  # the score alone would always say STANDARD
    assert fare.evaluate(fare.FareInputs(0, 2_000_000, "uv", 0, 0), pol).level == FareLevel.STEP_UP
    assert fare.evaluate(fare.FareInputs(0, 20_000, "uv", 0, 0), pol).level == FareLevel.STANDARD


@pytest.mark.parametrize("weights", [None, {"freshness": 0.1, "value": 0.2, "device": 0.1, "context": 0.1, "stale_value": 0.5}])
def test_scalar_and_vector_agree(cfg, weights):
    """Scalar FARE (Bob) and vectorised FARE (calibration/replay) agree, incl. the v0.2 f*v term."""
    pol = policy_body(deep_merge(cfg["fare"], {"weights": weights}), "P", 1) if weights else _pol(cfg)
    rng = np.random.default_rng(0)
    n = cfg["fare"]["normalization"]
    ages, vals = rng.integers(0, 28800, 500), rng.integers(1000, 3_000_000, 500)
    devs = rng.choice(["uv", "software"], 500)
    unc = rng.integers(0, 300, 500)
    X = fare.normalize_vec(ages, vals, np.where(devs == "uv", 0.0, 1.0), np.zeros(500), unc, 28800,
                           n["value_krw"]["low"], n["value_krw"]["high"], 3, cfg["fare"]["policy"]["max_clock_skew_s"])
    w = [pol["fare"]["weights_pm"].get(k, 0) / 1000 for k in fare.FEATURES]
    lv = fare.level_vec(fare.risk_vec(X, w), pol["fare"]["step_up_pm"] / 1000, pol["fare"]["defer_pm"] / 1000, vals,
                        pol["require_step_up_min_value_krw"])
    code = {FareLevel.STANDARD: 0, FareLevel.STEP_UP: 1, FareLevel.DEFER: 2}
    scalar = [code[fare.evaluate(fare.FareInputs(int(a), int(v), str(d), 0, int(u)), pol).level]
              for a, v, d, u in zip(ages, vals, devs, unc)]
    assert list(lv) == scalar


def test_stale_value_weight_zero_reproduces_v01(cfg):
    """Adding the interaction feature with weight 0 leaves every v0.1 risk unchanged."""
    pol4, pol5 = _pol(cfg), policy_body(deep_merge(cfg["fare"], {"weights": {"stale_value": 0.0}}), "P", 1)
    for age, val in ((0, 1000), (7200, 45000), (28800, 3_000_000)):
        x = fare.FareInputs(age, val, "software", 1, 100)
        assert fare.evaluate(x, pol4).risk == fare.evaluate(x, pol5).risk


def test_stale_value_term_couples_staleness_and_value(cfg):
    pol = policy_body(deep_merge(cfg["fare"], {"weights": {"freshness": 0.0, "value": 0.0, "device": 0.0, "context": 0.0,
                                                           "stale_value": 1.0}}), "P", 1)
    r = lambda age, val: fare.evaluate(fare.FareInputs(age, val, "uv", 0, 0), pol).risk
    assert r(0, 2_000_000) == 0.0 and r(28800, 10_000) == 0.0      # fresh OR cheap -> no interaction risk
    assert r(28800, 2_000_000) == pytest.approx(1.0) and r(14400, 2_000_000) == pytest.approx(0.5)
