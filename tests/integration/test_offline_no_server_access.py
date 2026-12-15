"""Ground truth and post-snapshot revocations are invisible to offline actors."""
import ast
import inspect

from offline_delivery.actors import alice, bob


def test_actor_modules_do_not_reference_server_or_manifests():
    for mod in (alice, bob):
        src = inspect.getsource(mod)
        tree = ast.parse(src)
        names = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        assert not any("server" in m or "scenario" in m or "experiments" in m for m in names), mod.__name__
        assert "truth_" not in src and "manifest" not in src


def test_post_snapshot_revocation_is_unknown_offline(make_world, fam):
    """S08: the server revokes after Bob's last snapshot; Bob cannot know (exposure) but
    SAR must not accept."""
    w = make_world("B2")
    c = fam("S08")[0]
    assert c["truth_revoked_unknown_offline"]
    r = w.run_case(c)
    assert r["decision"] == "AUTHORIZED"           # unavoidable offline exposure for a non-deferring system
    assert r["sar_decisions"] == "DISPUTED" and r["fulfillments"] == 0


def test_pre_snapshot_revocation_is_known_offline(make_world, fam):
    w = make_world("PROPOSED")
    c = fam("S02")[0]
    c.update(revocation="pre_known", revocation_reason="cancel", revocation_at=c["t_status"] - 60)
    r = w.run_case(c)
    assert (r["decision"], r["reason"]) == ("REJECTED", "STATUS_REVOKED")


def test_bob_trace_has_no_truth_fields(make_world, fam):
    w = make_world("PROPOSED")
    c = fam("S13")[0]
    w.run_case(c)
    b = w._bobs[c["courier_id"]]
    assert not any(k.startswith("truth") or k in ("attack", "uv_compromised") for k in b.ctx)


def test_revocation_does_not_leak_across_cases_sharing_a_customer(make_world, fam):
    """Regression: an account-compromise revocation in one case must not revoke another
    independent case of the same customer (ground truth would otherwise be wrong)."""
    w = make_world("B2")
    a, b = fam("S02", 2, seed=61)
    b["customer_id"] = a["customer_id"]
    a.update(revocation="pre_known", revocation_reason="account_compromise", revocation_at=a["t_status"] - 60)
    assert w.run_case(a)["reason"] == "STATUS_REVOKED"
    rb = w.run_case(b)
    assert not b["truth_unauthorized"] and rb["decision"] == "AUTHORIZED"
