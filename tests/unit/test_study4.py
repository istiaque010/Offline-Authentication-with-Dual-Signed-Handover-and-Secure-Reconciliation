"""Study 4: design A5 changes only revocations within the uncertainty window after the signed handover time."""
from pathlib import Path

import yaml

from offline_delivery.config import load_config
from offline_delivery.crypto.keys import KeyPair
from offline_delivery.experiments.benchmarks import UploadFactory, _profiles
from offline_delivery.experiments.v7b import _server_class, build_uploads
from offline_delivery.experiments.v7b_histories import _session
from offline_delivery.experiments.v8 import A5_OLD, a5_mutant, study4_seeds

ROOT = Path(__file__).resolve().parents[2]
T0 = 1_000_000


def _decision(tmp_path, cls, mode, revocation_after_s):
    cfg = load_config()
    s = cls(tmp_path / f"{cls.__module__}_{mode}_{revocation_after_s}", synchronous="NORMAL")
    f = UploadFactory(s, cfg)
    tau = T0 + 3600
    h = {"history_id": f"t{revocation_after_s}", "status_time": T0, "revocation_time": tau + revocation_after_s,
         "sessions": [_session("s1", tau, tau)], "uploads": [{"session": "s1", "time": tau + 7200}]}
    u = build_uploads(f, h, KeyPair.generate())[0]
    s.sar_mode = mode
    out = s.reconcile(u["upload"], u["time"], _profiles())["decision"]
    s.close()
    return out


def test_a5_substitution_applies_exactly_once():
    src = (ROOT / "src/offline_delivery/actors/server.py").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert src.count(A5_OLD) == 1
    old, new = a5_mutant(360)
    assert old == A5_OLD and new.endswith(A5_OLD) and "eff - t_i <= 360" in new


def test_a5_disputes_only_inside_the_window(tmp_path):
    a5 = _server_class(a5_mutant(360))
    plain = _server_class(None)
    assert _decision(tmp_path, plain, "full", 100) == "ACCEPTED"
    assert _decision(tmp_path, a5, "uncertainty", 100) == "DISPUTED"     # inside 360 s: sent to review
    assert _decision(tmp_path, a5, "uncertainty", 1000) == "ACCEPTED"    # outside the window: as SAR
    assert _decision(tmp_path, a5, "full", 100) == "ACCEPTED"            # the substitution is inert in other modes


def test_study4_seeds_are_unique_and_separate_from_study3():
    s4 = yaml.safe_load((ROOT / "config/study4_v8.yaml").read_text(encoding="utf-8"))
    s3 = yaml.safe_load((ROOT / "config/study3_v7.yaml").read_text(encoding="utf-8"))
    mine = study4_seeds(s4)
    assert len(mine) == 15 * 2 + 3 + 2 + 3 + 6
    v7 = {s3["v7b"]["seed_base"][m] + i for m in ("evaluation", "development") for i in range(50)}
    assert not mine & v7
