import pandas as pd

from offline_delivery.experiments import benchmarks as B
from offline_delivery.experiments.replay import Replayer, ProposedParams, validate_replay
from offline_delivery.data.scenario_generator import generate_mix


def test_component_latency_runs(cfg, tmp_root):
    d = B.component_latency(cfg, tmp_root, reps=5)
    assert set(d["component"]) == {"OAC", "FARE", "AOAP", "DSHR"} and (d["latency_ms"] > 0).all()


def test_sar_throughput_small(cfg, tmp_root):
    """Mixed queue (valid, duplicate, conflicting, tampered): both modes reach the expected states."""
    d = B.sar_throughput(cfg, tmp_root, [200], batch_size=32)
    assert set(d["mode"]) == {"per_event", "batched"}
    assert d["correct"].all() and (d["double_fulfillments"] == 0).all()
    assert (d["got_fulfillments"] == 194).all() and (d["got_REJECTED"] == 2).all() and (d["got_DISPUTED"] == 2).all()


def test_sar_batch_crash_is_atomic_and_recoverable(cfg, tmp_root):
    r = B.sar_batch_crash_restart(cfg, tmp_root, trials=2, batch=10)
    assert r["process_crashes_observed"] == 2
    assert r["no_partial_batch_visible"] == 2 and r["recovered_exactly_once"] == 2


def test_decision_replay_reproduces_execution(make_world, cfg):
    """Replay of the executed configuration must reproduce every decision (bypass)."""
    cases = generate_mix(cfg, 77, 150)
    rows = []
    w = make_world("PROPOSED")
    for c in cases:
        r = w.run_case(c, probe=True)
        r.update({k: c[k] for k in ("value_krw", "split", "truth_unauthorized")})
        rows.append(r)
    df = pd.DataFrame(rows)
    f = cfg["fare"]
    p = ProposedParams(tuple(f["weights"][k] for k in ("freshness", "value", "device", "context")),
                       f["thresholds"]["step_up"], f["thresholds"]["defer"], f["policy"]["max_status_age_s"],
                       f["policy"]["require_step_up_min_value_krw"])
    v = validate_replay(df, Replayer(df, cfg).proposed(p))
    assert v["mismatches"] == 0
