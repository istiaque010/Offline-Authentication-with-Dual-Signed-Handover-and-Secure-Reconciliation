"""v6 reconciliation baselines (D-48): each SAR mode removes exactly the intended check; full SAR unchanged."""
import pytest

from offline_delivery.actors.server import Server
from offline_delivery.experiments.benchmarks import UploadFactory, _profiles

NOW = 2_000_000


def _srv(tmp_path, cfg, mode):
    s = Server(tmp_path / mode, synchronous="NORMAL")
    s.sar_mode = mode
    return s, UploadFactory(s, cfg, n_customers=5, n_couriers=2)


@pytest.mark.parametrize("mode,dup_actions,conflict_actions", [
    ("full", 1, 1), ("upload_time_revocation", 1, 1), ("no_revocation", 1, 1), ("idempotent", 1, 2), ("naive", 2, 2)])
def test_duplicates_and_conflicts(tmp_path, cfg, mode, dup_actions, conflict_actions):
    s, f = _srv(tmp_path, cfg, mode)
    p, q = f.package(), f.package()
    u = f.upload(p, p["t0"] + 3600)
    s.reconcile(u, NOW, _profiles())
    s.reconcile(u, NOW, _profiles())
    assert s.fulfillment_actions(p["pkg"]) == dup_actions
    s.reconcile(f.upload(q, q["t0"] + 3600), NOW, _profiles())
    s.reconcile(f.upload(q, q["t0"] + 3700), NOW, _profiles())
    assert s.fulfillment_actions(q["pkg"]) == conflict_actions
    assert s.fulfillment_count(p["pkg"]) == 1     # the fulfillments table keeps its UNIQUE constraint


@pytest.mark.parametrize("mode,before,after", [
    ("full", "DISPUTED", "ACCEPTED"), ("upload_time_revocation", "DISPUTED", "DISPUTED"),
    ("no_revocation", "ACCEPTED", "ACCEPTED"), ("idempotent", "ACCEPTED", "ACCEPTED"), ("naive", "ACCEPTED", "ACCEPTED")])
def test_revocation_adjudication(tmp_path, cfg, mode, before, after):
    s, f = _srv(tmp_path, cfg, mode)
    t0 = 1_000_000
    p = f.package(t0, revoked_at=t0 + 1800)        # revoked before the handover (t_i = t0 + 1 h)
    assert s.reconcile(f.upload(p, t0 + 3600), NOW, _profiles())["decision"] == before
    q = f.package(t0, revoked_at=t0 + 7200)        # revoked after the handover
    assert s.reconcile(f.upload(q, t0 + 3600), NOW, _profiles())["decision"] == after


def test_default_mode_is_full(tmp_path):
    assert Server(tmp_path / "d").sar_mode == "full"
