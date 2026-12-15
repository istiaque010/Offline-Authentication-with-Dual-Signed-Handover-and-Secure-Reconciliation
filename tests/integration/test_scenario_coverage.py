"""All 20 scenario families x 4 systems: invariants hold (bypass for speed; the PNG
equivalence test and the experiment runner exercise real QR)."""
import pytest

from offline_delivery.data.scenario_generator import FAMILIES, generate_families
from offline_delivery.scenarios.registry import verdict


@pytest.mark.parametrize("system", ["B1", "B2", "B3", "PROPOSED"])
def test_all_families(make_world, cfg, system):
    w = make_world(system)
    cases = generate_families(cfg, 99, 2)
    assert {c["family"] for c in cases} == set(FAMILIES)
    fails = []
    for c in cases:
        r = w.run_case(c)
        v, d = verdict(c["family"], system, r)
        if v == "FAIL":
            fails.append((c["family"], d))
    assert not fails


def test_manifest_reproducible(cfg):
    a = generate_families(cfg, 7, 3)
    b = generate_families(cfg, 7, 3)
    assert a == b
    assert generate_families(cfg, 8, 3) != a


def test_splits_disjoint(cfg):
    from offline_delivery.data.scenario_generator import generate_mix
    m = generate_mix(cfg, 3, 600)
    ids = {s: {c["case_id"] for c in m if c["split"] == s} for s in ("train", "validation", "test")}
    assert not (ids["train"] & ids["test"]) and not (ids["validation"] & ids["test"]) and not (ids["train"] & ids["validation"])
    assert all(len(v) > 50 for v in ids.values())
