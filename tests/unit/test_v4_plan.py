"""v0.4 confirmatory plan (D-39..D-42): frozen policies, fresh seeds, non-inferiority test."""
import numpy as np
import pytest

from offline_delivery.config import deep_merge
from offline_delivery.experiments import v4
from offline_delivery.experiments.statistics import noninferiority_p, paired_bootstrap_diff, paired_bootstrap_samples


def test_frozen_policies_equal_stored_v03_selections(cfg):
    S = v4.frozen_specs(cfg)
    assert set(S) == set(v4.LABELS)
    assert S["PROPOSED_v04"]["params"].assurance_floor == "all"
    assert S["PROPOSED_v03"]["params"].assurance_floor == "uv_available"


def test_frozen_policy_drift_is_rejected(cfg):
    bad = deep_merge(cfg, {"experiment_plan": {"v4": {"frozen_policies": {"PROPOSED_v04": {"defer": 0.4}}}}})
    with pytest.raises(RuntimeError):
        v4.frozen_specs(bad)


def test_v4_seeds_are_fresh_and_unique(cfg):
    info = v4.check_fresh(cfg)
    assert info["overlap"] == [] and info["prior_seeds_checked"] > 0
    prior = {s for k, st in cfg["experiment_plan"]["stages"].items() if not k.startswith("v4") for s in st["seeds"]}
    assert not prior & set(info["v4_seeds"])


def test_reused_seed_is_rejected(cfg):
    # Seed 5001 is used by the v3 key-compromise manifest (data/manifests/v3_kc.jsonl). The generated manifests are
    # not stored in the repository; run `python -m offline_delivery.cli experiment --stage v3` to create them.
    if not (v4.ROOT / "data" / "manifests" / "v3_kc.jsonl").exists():
        pytest.skip("needs the generated case manifest data/manifests/v3_kc.jsonl (created by stage v3)")
    bad =deep_merge(cfg, {"experiment_plan": {"v4": {"fresh_seeds": {"kc": {"seeds": [5001, 9202, 9203]}}}}})
    with pytest.raises(RuntimeError):
        v4.check_fresh(bad)


def test_noninferiority_p_and_refactored_bootstrap():
    r = np.random.default_rng(3)
    a, b = r.random(20000) < 0.03, r.random(20000) < 0.03
    st = np.repeat([1, 2], 10000)
    s = paired_bootstrap_samples(a, b, st, 500, seed=9)
    d, lo, hi = paired_bootstrap_diff(a, b, st, 500, seed=9)
    assert (lo, hi) == (float(np.quantile(s, 0.025)), float(np.quantile(s, 0.975)))
    assert noninferiority_p(s, 0.01) < 0.01          # diff ~ 0, margin 1 pp: non-inferior
    assert noninferiority_p(s, -0.01) > 0.99         # margin below the effect: not shown
