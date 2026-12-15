"""Re-run the pre-registered evaluation stages v7a/v7b (Study 3) and v8a/v8b (Study 4) from this public repository.

The original drivers (scripts/run_study3.py, scripts/run_study4.py) refuse to run an evaluation unless every frozen
file matches the SHA-256 recorded at freeze time. Two of those files are study-plan documents that are not part of
this repository. This wrapper therefore:

  1. checks every *published* frozen file against freeze/STUDY3_FREEZE.json or freeze/STUDY4_FREEZE.json and stops
     on any mismatch (so the code that runs is byte-identical to the code that was frozen);
  2. lists the unpublished plan documents instead of hashing them;
  3. runs the same evaluation functions, with the same configuration and seeds, as the original drivers.

Usage:
  python scripts/reproduce_frozen_stage.py study3 [v7a] [v7b]
  python scripts/reproduce_frozen_stage.py study4 [v8a] [v8b]
  python scripts/reproduce_frozen_stage.py check            # hash check only, runs nothing

Afterwards, analyse with:
  python scripts/analyse_study3.py v7a v7b
  python scripts/run_study4.py analyse v8a v8b
"""
import hashlib
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))

FREEZES = {"study3": ROOT / "freeze" / "STUDY3_FREEZE.json", "study4": ROOT / "freeze" / "STUDY4_FREEZE.json"}
UNPUBLISHED_PREFIX = "docs/plans/"


def check(study: str) -> None:
    frozen = json.loads(FREEZES[study].read_text(encoding="utf-8"))
    print(f"{study}: frozen {frozen['frozen_utc']}")
    bad = []
    for rel, digest in frozen["sha256"].items():
        if rel.startswith(UNPUBLISHED_PREFIX):
            print(f"  not published  {rel}")
            continue
        ok = hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() == digest
        print(f"  {'OK      ' if ok else 'CHANGED '}       {rel}")
        if not ok:
            bad.append(rel)
    if bad:
        raise SystemExit(f"{study}: {len(bad)} frozen file(s) differ from the freeze record: {bad}")


def main() -> None:
    if len(sys.argv) < 2 or sys.argv[1] not in ("study3", "study4", "check"):
        raise SystemExit(__doc__)
    cmd, stages = sys.argv[1], sys.argv[2:]
    if cmd == "check":
        check("study3")
        check("study4")
        return
    check(cmd)

    from offline_delivery.config import load_config
    cfg = load_config()
    study3 = yaml.safe_load((ROOT / "config" / "study3_v7.yaml").read_text(encoding="utf-8"))
    if cmd == "study3":
        import run_study3
        from offline_delivery.experiments import v7a, v7b
        run_study3.fresh(cfg, study3)
        for s in stages or ["v7a", "v7b"]:
            {"v7a": v7a, "v7b": v7b}[s].run(cfg, study3, "evaluation")
    else:
        from offline_delivery.experiments import v8
        study4 = yaml.safe_load((ROOT / "config" / "study4_v8.yaml").read_text(encoding="utf-8"))
        v8.check_fresh(cfg, study4, study3)
        for s in stages or ["v8a", "v8b"]:
            {"v8a": v8.run_v8a, "v8b": v8.run_v8b}[s](cfg, study4, "evaluation")


if __name__ == "__main__":
    main()
