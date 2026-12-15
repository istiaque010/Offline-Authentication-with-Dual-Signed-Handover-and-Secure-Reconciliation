from dataclasses import asdict

from offline_delivery.actors.server import Server
from offline_delivery.baselines.proposed import all_profiles
from offline_delivery.experiments.benchmarks import UploadFactory


def _setup(cfg, tmp_root):
    s = Server(tmp_root / "srv")
    return s, UploadFactory(s, cfg, 5, 2), {k: asdict(v) for k, v in all_profiles().items()}


def test_accept_duplicate_conflict(cfg, tmp_root):
    s, f, prof = _setup(cfg, tmp_root)
    p = f.package()
    u = f.upload(p, p["t0"] + 3600)
    assert s.reconcile(u, 2_000_000, prof)["decision"] == "ACCEPTED"
    assert s.reconcile(u, 2_000_000, prof)["decision"] == "ALREADY_PROCESSED"
    other = s.reconcile(f.upload(p, p["t0"] + 3601), 2_000_000, prof)
    assert (other["decision"], other["reason"]) == ("DISPUTED", "CONFLICTING_FULFILLMENT")
    assert s.fulfillment_count(p["pkg"]) == 1
    s.close()


def test_tampered_and_garbage_rejected(cfg, tmp_root):
    s, f, prof = _setup(cfg, tmp_root)
    p = f.package()
    assert s.reconcile(f.upload(p, p["t0"] + 3600, tamper=True), 2_000_000, prof)["decision"] == "REJECTED"
    assert s.reconcile({"b": b"\x00"}, 2_000_000, prof)["decision"] == "REJECTED"
    assert s.reconcile("junk", 2_000_000, prof)["decision"] == "REJECTED"
    assert s.fulfillment_count(p["pkg"]) == 0
    s.close()


def test_revocation_adjudication(cfg, tmp_root):
    s, f, prof = _setup(cfg, tmp_root)
    during = f.package(revoked_at=1_000_000 + 1800)  # after snapshot (t0), before handover
    r = s.reconcile(f.upload(during, during["t0"] + 3600), 2_000_000, prof)
    assert (r["decision"], r["reason"]) == ("DISPUTED", "REVOKED_DURING_OUTAGE")
    after = f.package(revoked_at=1_000_000 + 7200)   # after handover
    r = s.reconcile(f.upload(after, after["t0"] + 3600), 2_000_000, prof)
    assert (r["decision"], r["reason"]) == ("ACCEPTED", "REVOKED_AFTER_HANDOVER")
    s.close()


def test_rollback_on_failure_inside_transaction(cfg, tmp_root):
    s, f, prof = _setup(cfg, tmp_root)
    p = f.package()
    u = f.upload(p, p["t0"] + 3600)
    s.failpoint = "raise_after_event_insert"
    try:
        s.reconcile(u, 2_000_000, prof)
    except RuntimeError:
        pass
    assert s.db.execute("SELECT COUNT(*) FROM handover_events").fetchone()[0] == 0
    s.failpoint = None
    assert s.reconcile(u, 2_000_000, prof)["decision"] == "ACCEPTED"
    s.close()
