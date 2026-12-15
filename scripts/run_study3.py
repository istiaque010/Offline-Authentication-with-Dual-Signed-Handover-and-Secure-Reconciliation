"""Study 3 driver. Development runs use development seeds only; an evaluation run refuses to start unless every
frozen file still matches docs/plans/STUDY3_FREEZE.json and the seeds are fresh.

  python scripts/run_study3.py dev|freeze|eval [v7a|v7b]
"""
import glob
import hashlib
import json
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from offline_delivery.config import load_config  # noqa: E402
from offline_delivery.experiments import v6, v7a, v7b  # noqa: E402

FROZEN = ["docs/plans/STUDY3_DUAL_SIGNATURE_AND_RECONCILIATION_ORACLE.md", "docs/plans/STUDY3_ORACLE_SEMANTICS.md",
          "config/study3_v7.yaml", "scripts/run_study3.py", "src/offline_delivery/actors/server.py",
          "src/offline_delivery/protocol/dshr.py", "src/offline_delivery/experiments/v7a.py",
          "src/offline_delivery/experiments/attribution_v7a.py", "src/offline_delivery/experiments/v7b.py",
          "src/offline_delivery/experiments/v7b_histories.py", "src/offline_delivery/experiments/oracle_v7b.py",
          "src/offline_delivery/experiments/analysis_v7.py"]
FREEZE = ROOT / "docs" / "plans" / "STUDY3_FREEZE.json"


def hashes() -> dict:
    return {f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest() for f in FROZEN}


def fresh(cfg: dict, study: dict) -> dict:
    prior = set()
    for f in glob.glob(str(ROOT / "data" / "manifests" / "*.jsonl")):
        with open(f, encoding="utf-8") as fh:
            prior |= {json.loads(line).get("seed") for line in fh}
    for st in cfg["experiment_plan"]["stages"].values():
        prior |= set(st["seeds"])
    prior |= set(v6.v6_seeds(cfg))
    prior |= set(range(10001, 13522))   # reserved by the unexecuted Study 1 and Study 2 plans
    prior |= set(range(15001, 15702))
    prior.discard(None)
    a, b = study["v7a"], study["v7b"]
    mine = set()
    for mode in ("evaluation", "development"):
        mine |= set(range(a["seed_base"][mode], a["seed_base"][mode] + 60))
        mine |= set(range(b["seed_base"][mode], b["seed_base"][mode] + 50))
        mine |= set(range(b["crash"]["seed_base"][mode], b["crash"]["seed_base"][mode] + 30))
    clash = sorted(mine & prior)
    if clash:
        raise SystemExit(f"seeds are not fresh: {clash[:10]}")
    return {"prior_seeds_checked": len(prior), "study3_seeds": len(mine), "overlap": clash}


def main() -> None:
    cmd = sys.argv[1]
    which = sys.argv[2:] or ["v7a", "v7b"]
    cfg = load_config()
    study = yaml.safe_load((ROOT / "config" / "study3_v7.yaml").read_text(encoding="utf-8"))
    if cmd == "freeze":
        FREEZE.write_text(json.dumps({"frozen_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                      "freshness": fresh(cfg, study), "sha256": hashes()}, indent=2))
        print("frozen", FREEZE)
        return
    mode = "development"
    if cmd == "eval":
        mode = "evaluation"
        frozen = json.loads(FREEZE.read_text())
        if frozen["sha256"] != hashes():
            raise SystemExit("a frozen file changed after the freeze: " + str([k for k, v in hashes().items() if frozen["sha256"][k] != v]))
    fresh(cfg, study)
    for w in which:
        {"v7a": v7a, "v7b": v7b}[w].run(cfg, study, mode)


if __name__ == "__main__":
    main()
