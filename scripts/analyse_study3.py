"""Analyse Study 3: python scripts/analyse_study3.py [v7a|v7b|v7a_dev|v7b_dev ...]"""
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from offline_delivery.experiments import analysis_v7  # noqa: E402

study = yaml.safe_load((ROOT / "config" / "study3_v7.yaml").read_text(encoding="utf-8"))
for stage in sys.argv[1:]:
    fn = analysis_v7.analyse_v7a if stage.startswith("v7a") else analysis_v7.analyse_v7b
    print(stage, fn(study, stage))
