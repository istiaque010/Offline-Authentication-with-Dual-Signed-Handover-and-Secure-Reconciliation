from offline_delivery.experiments.benchmarks import sar_concurrency_race, sar_crash_restart


def test_crash_mid_transaction_then_retry_exactly_once(cfg, tmp_root):
    r = sar_crash_restart(cfg, tmp_root, trials=3)
    assert r["process_crashes_observed"] == 3 and r["recovered_exactly_once"] == 3


def test_concurrent_conflicting_submissions(cfg, tmp_root):
    r = sar_concurrency_race(cfg, tmp_root, packages=15, procs=4)
    assert r["packages_with_double_fulfillment"] == 0
    assert r["packages_with_exactly_one_fulfillment"] == 15
    assert r["accepted"] == 15 and r["disputed"] == 45
