"""Study 3 flags are off by default, and the oracle stays independent of the reconciliation code."""
import ast
from pathlib import Path

import yaml

from offline_delivery.actors.server import Server
from offline_delivery.experiments.oracle_v7b import evaluate
from offline_delivery.protocol import dshr
from offline_delivery.crypto.keys import KeyPair

ROOT = Path(__file__).resolve().parents[2]


def _history(**kw):
    h = {"history_id": "t", "status_time": 100, "revocation_time": None,
         "sessions": [{"session": "s1", "physical_handover": True, "handover_time": 200, "recipient_ack": "valid",
                       "evidence_altered": False, "agreed_false_record": False}],
         "uploads": [{"session": "s1", "time": 300}]}
    h.update(kw)
    return h


def test_server_defaults_match_the_specified_design(tmp_path):
    s = Server(tmp_path)
    assert (s.sar_mode, s.upload_auth, s.upload_tokens) == ("full", "seal", {})
    s.close()


def test_verify_dshr_default_requires_both_signatures():
    a, b = KeyPair.generate(), KeyPair.generate()
    st = dshr.statement("O", "P", bytes(16), bytes(32), 1, a.public_bytes, b.public_bytes)
    da, db = dshr.sign_statement(a, st), dshr.sign_statement(b, st)
    assert dshr.verify_dshr({"stmt": st, "sig_da": da, "sig_db": db})
    assert not dshr.verify_dshr({"stmt": st, "sig_da": da})
    assert not dshr.verify_dshr({"stmt": st, "sig_db": db})
    assert dshr.verify_dshr({"stmt": st, "sig_da": da}, "recipient")
    assert dshr.verify_dshr({"stmt": st, "sig_db": db}, "courier")


def test_oracle_imports_nothing_from_the_package():
    tree = ast.parse((ROOT / "src/offline_delivery/experiments/oracle_v7b.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0 and not (node.module or "").startswith("offline_delivery")
        if isinstance(node, ast.Import):
            assert not any(x.name.startswith("offline_delivery") for x in node.names)


def test_oracle_view_hides_the_signed_time():
    from offline_delivery.experiments.v7b_histories import _session, oracle_view
    h = _history(sessions=[_session("s1", 200, 150)])
    assert "signed_time" not in oracle_view(dict(h, stratum="x"))["sessions"][0]


def test_oracle_examples_from_the_specification():
    assert evaluate(_history())["class"] == "H1"
    h4 = evaluate(_history(revocation_time=200))
    assert (h4["class"], h4["expected_fulfilled"], h4["expected_flag"]) == ("H4", None, "incident")
    assert evaluate(_history(revocation_time=100))["class"] == "H3"
    h2 = _history(revocation_time=250)
    assert evaluate(h2)["expected_fulfilled"] == "s1"
    assert evaluate(h2, "S2")["expected_fulfilled"] is None


def test_study3_seeds_do_not_overlap_each_other():
    study = yaml.safe_load((ROOT / "config/study3_v7.yaml").read_text(encoding="utf-8"))
    a, b = study["v7a"]["seed_base"], study["v7b"]["seed_base"]
    assert len({a["evaluation"], a["development"], b["evaluation"], b["development"]}) == 4
