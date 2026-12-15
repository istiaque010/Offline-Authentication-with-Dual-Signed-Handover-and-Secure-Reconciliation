"""Study 3 checks on DEVELOPMENT seeds only: export the reference set, compare its labels with the oracle, and
confirm that the oracle detects deliberately broken reconcilers. Nothing here touches evaluation seeds.

  python scripts/study3_dev_checks.py export|compare|mutants
"""
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from offline_delivery.config import load_config  # noqa: E402
from offline_delivery.experiments import analysis_v7, v7b  # noqa: E402
from offline_delivery.experiments.oracle_v7b import evaluate  # noqa: E402
from offline_delivery.experiments.v7b_histories import generate, oracle_view  # noqa: E402

OUT = ROOT / "results" / "processed" / "v7b_dev"
MUTANTS = {
    "M1_strict_revocation_compare": ('if eff <= t_i or self.sar_mode == "upload_time_revocation":', 'if eff < t_i or self.sar_mode == "upload_time_revocation":'),
    "M2_upload_time_for_handover_time": ('if eff <= t_i or self.sar_mode == "upload_time_revocation":', "if eff <= now:"),
    "M3_no_status_comparison": ("if eff <= t_status:\n", "if False:\n"),
    "M4_no_package_uniqueness": ('unique_pkg = self.sar_mode not in ("naive", "idempotent")', "unique_pkg = False"),
    "M5_no_event_deduplication": ('if self.sar_mode == "naive":  # baseline: no event deduplication', "if True:"),
    "M6_last_upload_wins": ("decision, reason = SarDecision.DISPUTED, Reason.CONFLICTING_FULFILLMENT",
                            'self.db.execute("DELETE FROM fulfillments WHERE package_id=?", (pkg,))'),
    "M7_event_without_fulfillment": ('"INSERT INTO fulfillments VALUES(?,?,?,?)", (pkg, order, eid, now))', '"SELECT ?,?,?,?", (pkg, order, eid, now))'),
    "M8_stated_time_not_checked": ('if st != expect or st.get("t_i") != t_i:', "if st != expect:"),
}


def main() -> None:
    cmd = sys.argv[1]
    study = yaml.safe_load((ROOT / "config" / "study3_v7.yaml").read_text(encoding="utf-8"))
    plan = study["v7b"]
    OUT.mkdir(parents=True, exist_ok=True)
    per = plan["reference_set_per_stratum"]
    if cmd in ("export", "compare"):
        hs = []
        for i, st in enumerate(plan["strata"]):
            hs += generate(st, plan["seed_base"]["development"] + 40 + i, per, plan)
        views = [oracle_view(h) for h in hs]
        if cmd == "export":
            (OUT / "reference_histories.json").write_text(json.dumps(views, indent=1))
            print("exported", len(views))
            return
        labels = json.loads((OUT / "reference_labels.json").read_text())
        bad = []
        for v in views:
            lab = labels[v["history_id"]]
            for sem in ("S1", "S2", "S3"):
                e = evaluate(v, sem)
                got = {k: e[k] for k in ("class", "expected_fulfilled", "expected_flag", "decidable")}
                if got != lab[sem]:
                    bad.append((v["history_id"], sem, got, lab[sem]))
        (OUT / "reference_comparison.json").write_text(json.dumps({"histories": len(views), "labels_compared": 3 * len(views), "disagreements": bad}, indent=1))
        print("compared", 3 * len(views), "labels; disagreements:", len(bad))
        for b in bad[:20]:
            print(b)
        return
    cfg = load_config()
    rt = ROOT / cfg["default"]["runtime_dir"] / "v7b_dev"
    hs = {h["history_id"]: h for h in json.loads((ROOT / "results" / "raw" / "v7b_dev" / "histories.json").read_text())}
    seeds = json.loads((ROOT / "results" / "raw" / "v7b_dev" / "seeds.json").read_text())["strata"]
    spec = plan["designs"]["SAR"]
    results = {}

    def errors(mutant):
        rows = []
        for st in [x for x in plan["strata"] if x != "B12"]:   # B12's concurrent outcomes vary between runs
            rows += v7b.replay((st, "SAR", spec, 0, seeds[st], str(rt / st), 86400, mutant))
        sc = analysis_v7.score(hs, rows)
        sc = sc[sc.decidable & (sc.semantics == "S1")]
        return {m: int(sc[m].sum()) for m in analysis_v7.METRICS}

    base = errors(None)
    results["unmodified_SAR"] = base
    for name, m in MUTANTS.items():
        e = errors(m)
        results[name] = dict(e, detected=e != base)
        print(name, results[name])
    (OUT / "mutants.json").write_text(json.dumps(results, indent=1))
    print("undetected:", [k for k, v in results.items() if k != "unmodified_SAR" and not v["detected"]])


if __name__ == "__main__":
    main()
