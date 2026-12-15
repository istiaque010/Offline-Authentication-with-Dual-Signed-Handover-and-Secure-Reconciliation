"""Study 4 driver (docs/plans/STUDY4_UNCERTAINTY_ADJUDICATION_AND_FIXED_RULE.md).

  python scripts/run_study4.py calibrate          # v8b: choose L* on stage v3 VALIDATION data (before the freeze)
  python scripts/run_study4.py dev [v8a|v8b]      # development seeds, pipeline check only
  python scripts/run_study4.py freeze             # record SHA-256 of the plan, config, code and calibration
  python scripts/run_study4.py eval [v8a|v8b]     # refuses to run unless every frozen file is unchanged
  python scripts/run_study4.py analyse STAGE...   # v8a, v8b, v8a_dev, v8b_dev
"""
import hashlib
import json
import sys
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from offline_delivery.config import load_config  # noqa: E402
from offline_delivery.experiments import v8  # noqa: E402

FROZEN = ["docs/plans/STUDY4_UNCERTAINTY_ADJUDICATION_AND_FIXED_RULE.md", "config/study4_v8.yaml",
          "scripts/run_study4.py", "src/offline_delivery/experiments/v8.py", "src/offline_delivery/actors/server.py",
          "src/offline_delivery/experiments/v7b.py", "src/offline_delivery/experiments/v7b_histories.py",
          "src/offline_delivery/experiments/oracle_v7b.py", "src/offline_delivery/experiments/analysis_v7.py",
          "src/offline_delivery/experiments/v4.py", "src/offline_delivery/experiments/replay.py",
          "src/offline_delivery/experiments/calibration.py", "src/offline_delivery/experiments/calibration_v3.py",
          "results/processed/v8b_calibration/calibration.json"]
FREEZE = ROOT / "docs" / "plans" / "STUDY4_FREEZE.json"


def hashes() -> dict:
    return {f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest() for f in FROZEN}


def main() -> None:
    cmd, args = sys.argv[1], sys.argv[2:]
    cfg = load_config()
    study = yaml.safe_load((ROOT / "config" / "study4_v8.yaml").read_text(encoding="utf-8"))
    study3 = yaml.safe_load((ROOT / "config" / "study3_v7.yaml").read_text(encoding="utf-8"))
    if cmd == "calibrate":
        v8.calibrate_v8b(cfg, study)
        return
    if cmd == "analyse":
        for stage in args:
            fn = v8.analyse_v8a if stage.startswith("v8a") else v8.analyse_v8b
            print(stage, json.dumps(fn(study, stage), indent=2))
        return
    fresh = v8.check_fresh(cfg, study, study3)
    if cmd == "freeze":
        FREEZE.write_text(json.dumps({"frozen_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                      "freshness": fresh, "sha256": hashes()}, indent=2))
        print("frozen", FREEZE)
        return
    mode = {"dev": "development", "eval": "evaluation"}[cmd]
    if mode == "evaluation":
        frozen = json.loads(FREEZE.read_text())
        changed = [k for k, v in hashes().items() if frozen["sha256"].get(k) != v]
        if changed:
            raise SystemExit("a frozen file changed after the freeze: " + str(changed))
    for w in args or ["v8a", "v8b"]:
        {"v8a": v8.run_v8a, "v8b": v8.run_v8b}[w](cfg, study, mode)


if __name__ == "__main__":
    main()
