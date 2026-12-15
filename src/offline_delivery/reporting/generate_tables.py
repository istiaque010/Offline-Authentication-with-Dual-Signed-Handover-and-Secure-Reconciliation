"""T01-T10 and QT01-QT02 (CSV + Markdown + LaTeX) from measured artifacts, plus the
scenario matrix and invariant report."""
from __future__ import annotations

import json
import shutil
import xml.etree.ElementTree as ET
from dataclasses import asdict
from pathlib import Path

import numpy as np
import pandas as pd

from ..baselines.proposed import all_profiles
from ..config import ROOT, load_config
from ..data.scenario_generator import FAMILIES
from ..experiments.analysis import environment_table

SYS = ["B1", "B2", "B3", "PROPOSED"]


def _md(df: pd.DataFrame) -> str:
    cols = [str(c) for c in df.columns]
    out = ["| " + " | ".join(cols) + " |", "|" + "---|" * len(cols)]
    for r in df.itertuples(index=False):
        out.append("| " + " | ".join(_fmt(v) for v in r) + " |")
    return "\n".join(out)


def _fmt(v) -> str:
    if isinstance(v, float):
        if np.isnan(v):
            return "—"
        return f"{v:.4g}"
    return str(v).replace("|", "/")


def _tex(df: pd.DataFrame, caption: str, label: str) -> str:
    esc = lambda s: str(s).replace("\\", "\\textbackslash{}").replace("_", "\\_").replace("%", "\\%").replace("&", "\\&").replace("#", "\\#")
    lines = ["\\begin{table}[t]", "\\centering", "\\scriptsize", f"\\caption{{{esc(caption)}}}", f"\\label{{{label}}}",
             "\\begin{tabular}{" + "l" * len(df.columns) + "}", "\\hline", " & ".join(esc(c) for c in df.columns) + " \\\\", "\\hline"]
    for r in df.itertuples(index=False):
        lines.append(" & ".join(esc(_fmt(v)) for v in r) + " \\\\")
    lines += ["\\hline", "\\end{tabular}", "\\end{table}"]
    return "\n".join(lines)


def make_tables(stage: str, cfg: dict | None = None, log=print) -> list[dict]:
    cfg = cfg or load_config()
    P = ROOT / "results" / "processed" / stage
    R = ROOT / "results" / "raw" / stage
    out = ROOT / "results" / "tables" / stage
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    made = []
    calib = json.loads((P / "calibration.json").read_text(encoding="utf-8"))
    tp = str(cfg["experiment_plan"]["tau_primary"])

    def emit(tid, title, df, sources, method="counts", notes=""):
        base = out / tid
        df.to_csv(f"{base}.csv", index=False)
        Path(f"{base}.md").write_text(f"### {tid}: {title}\n\n{_md(df)}\n\n{notes}\n", encoding="utf-8")
        Path(f"{base}.tex").write_text(_tex(df, f"{tid}: {title}", f"tab:{tid.lower()}"), encoding="utf-8")
        made.append({"artifact_id": tid, "outputs": [f"{base}.csv", f"{base}.md", f"{base}.tex"],
                     "sources": [str(Path(s).relative_to(ROOT)) for s in sources], "columns": list(df.columns), "method": method})
        log(f"  {tid} ({len(df)} rows)")

    # T01 ------------------------------------------------------------------
    env = environment_table()
    q = cfg["qr"]
    extra = pd.DataFrame([("SQLite journal mode", "WAL"), ("SQLite synchronous (actors / server)",
                           f"{cfg['default']['sqlite']['actor_synchronous']} / {cfg['default']['sqlite']['server_synchronous']}"),
                          ("QR settings", f"ECC {q['ecc']}, {q['encoding']}, box {q['box_size']}, border {q['border']}, "
                                          f"≤{q['max_frame_chars']} chars/frame, ≤{q['max_frames']} frames, decoder {q['decoder']}"),
                          ("Bulk-experiment transport", cfg["experiment_plan"]["stages"][stage]["transport"] + " (labelled; QR results only from png)"),
                          ("Image generation included in QR timings", "yes (encode = QR build + PNG write)"),
                          ("Seeds", str(cfg["experiment_plan"]["stages"][stage]["seeds"]))], columns=["item", "value"])
    emit("T01", "Experimental platform and configuration", pd.concat([env, extra]), [ROOT / "config" / "default.yaml"])

    # T02 ------------------------------------------------------------------
    mf = ROOT / "data" / "manifests" / f"{stage}_mix.jsonl"
    m = pd.read_json(mf, lines=True)
    rows = [("cases (operational mix)", len(m)), ("workload seeds", ", ".join(map(str, sorted(m["seed"].unique())))),
            ("customers / couriers", f"{m['customer_id'].nunique()} / {m['courier_id'].nunique()}"),
            ("split train/val/test", " / ".join(str((m["split"] == s).sum()) for s in ("train", "validation", "test"))),
            ("value KRW median [p5, p95]", f"{m['value_krw'].median():.0f} [{m['value_krw'].quantile(.05):.0f}, {m['value_krw'].quantile(.95):.0f}]"),
            ("value bands low/med/high", " / ".join(str((m["value_band"] == b).sum()) for b in ("low", "medium", "high"))),
            ("device class uv/software", " / ".join(str((m["device_class"] == b).sum()) for b in ("uv", "software"))),
            ("outage hours (grid)", str(cfg["scenarios"]["outage_hours"])),
            ("snapshot lag min (grid)", str(cfg["scenarios"]["snapshot_lag_minutes"])),
            ("unauthorized attempts (truth)", int(m["truth_unauthorized"].sum())),
            ("revoked & unknown offline", int(m["truth_revoked_unknown_offline"].sum()))]
    for k, v in m["attack"].value_counts().items():
        rows.append((f"attack: {k}", int(v)))
    for k, v in m[m["revocation"] != "none"].groupby(["revocation", "revocation_reason"]).size().items():
        rows.append((f"revocation: {k[0]} / {k[1]}", int(v)))
    s = cfg["scenarios"]
    rows += [("ASSUMPTION attack rate", s["attack_rate"]), ("ASSUMPTION attack mix", json.dumps(s["attack_mix"])),
             ("ASSUMPTION value targeting alpha", s["attacker_value_targeting_alpha"]),
             ("ASSUMPTION revocation hazard /h", s["revocation"]["hazard_per_hour"]),
             ("ASSUMPTION P(UV stolen | key stolen)", s["uv_compromise_given_key_compromise"]),
             ("data provenance", "fully synthetic (no public dataset); keys from OS CSPRNG at run time")]
    emit("T02", "Synthetic workload and threat model", pd.DataFrame(rows, columns=["item", "value"]).astype(str), [mf])

    # T03 ------------------------------------------------------------------
    caps = pd.DataFrame([p.capabilities() for p in all_profiles(calib["b3"][tp].get("max_age_s")).values()])
    emit("T03", "Baseline protocol capabilities", caps.set_index("System").T.reset_index().rename(columns={"index": "capability"}),
         [ROOT / "config" / "baselines.yaml"])

    # T04 ------------------------------------------------------------------
    f = cfg["fare"]
    pc = calib["proposed"][tp]
    rows = [("factor f (freshness)", "min(1, status_age / max_status_age)", f["weights"]["freshness"], pc.get("weights", [None] * 4)[0]),
            ("factor v (value)", f"clip(ln(v/{f['normalization']['value_krw']['low']})/ln({f['normalization']['value_krw']['high']}/{f['normalization']['value_krw']['low']}),0,1)",
             f["weights"]["value"], pc.get("weights", [None] * 4)[1]),
            ("factor d (device)", f"uv={f['normalization']['device_risk']['uv']}, software={f['normalization']['device_risk']['software']}",
             f["weights"]["device"], pc.get("weights", [None] * 4)[2]),
            ("factor c (context)", "0.5*min(1,failed/3)+0.5*min(1,clock_unc/max_skew)", f["weights"]["context"], pc.get("weights", [None] * 4)[3]),
            ("threshold step-up", "R >= step_up", f["thresholds"]["step_up"], pc.get("step_up")),
            ("threshold defer", "R >= defer", f["thresholds"]["defer"], pc.get("defer")),
            ("HARD max status age (s)", "mandatory DEFER", f["policy"]["max_status_age_s"], pc.get("max_age_s")),
            ("HARD step-up value floor (KRW)", "mandatory evidence", f["policy"]["require_step_up_min_value_krw"], pc.get("step_up_floor_krw")),
            ("HARD clock skew (s)", "future-dated / validity", f["policy"]["max_clock_skew_s"], f["policy"]["max_clock_skew_s"]),
            ("HARD OAC validity (s)", "REJECT when expired", f["policy"]["oac_validity_s"], f["policy"]["oac_validity_s"]),
            ("HARD challenge lifetime (s)", "REJECT when expired", f["policy"]["challenge_lifetime_s"], f["policy"]["challenge_lifetime_s"]),
            ("B3 fixed max age (s)", "tuned on validation", cfg["baselines"]["b3"]["default_max_age_s"], calib["b3"][tp].get("max_age_s")),
            ("calibration objective", f"max LDSR s.t. UAR <= {tp} (validation)", "", ""),
            ("weight / threshold grid", f"simplex step {cfg['experiment_plan']['calibration']['weight_grid_step']}; "
                                        f"{len(cfg['experiment_plan']['calibration']['threshold_grid'])} thresholds", "", "")]
    emit("T04", "FARE policy configuration (pre-calibration default vs calibrated)",
         pd.DataFrame(rows, columns=["parameter", "definition", "default", f"calibrated (tau={tp})"]).astype(str),
         [P / "calibration.json", ROOT / "config" / "fare.yaml"])

    # T05 ------------------------------------------------------------------
    t5 = pd.read_csv(P / "t05_attack_outcomes.csv")
    for c in ("AUTHORIZED", "REJECTED", "DEFERRED"):
        if c not in t5:
            t5[c] = 0
    t5["n"] = t5[["AUTHORIZED", "REJECTED", "DEFERRED"]].sum(axis=1)
    caveat = {"relay": "accepted relays are an expected limitation (no proximity)",
              "compromise": "software-key possession cannot be distinguished from Alice",
              "revoked_cancel": "unknowable offline; SAR adjudicates", "revoked_reassign": "unknowable offline; SAR adjudicates",
              "revoked_account_compromise": "unknowable offline; SAR adjudicates"}
    t5["caveat"] = t5["attack_or_revocation"].map(caveat).fillna("")
    emit("T05", "Attack-specific verification outcomes (held-out test, offline+online)",
         t5[["attack_or_revocation", "system", "n", "AUTHORIZED", "REJECTED", "DEFERRED", "caveat"]], [P / "t05_attack_outcomes.csv"])

    # T06 ------------------------------------------------------------------
    tr = pd.read_json(R / "trials.jsonl", lines=True)
    race = json.loads((R / "bench_sar_race_crash.json").read_text(encoding="utf-8")) if (R / "bench_sar_race_crash.json").exists() else {}
    hp = tr["system"].isin(["B2", "B3", "PROPOSED"])
    prop_hard = cfg["fare"]["policy"]["max_status_age_s"]

    def inv(iid, desc, mask, fail_mask, note=""):
        return {"invariant": iid, "property": desc, "checks": int(mask.sum()), "failures": int((mask & fail_mask).sum()), "note": note}

    auth = tr["decision"] == "AUTHORIZED"
    rows = [inv("I1", "no valid OAC signature -> never authorize", tr["attack"] == "forged", auth),
            inv("I2", "wrong order/package binding -> never authorize", tr["attack"] == "substitution", auth),
            inv("I3", "mandatory freshness violated -> never authorize (PROPOSED)",
                (tr["system"] == "PROPOSED") & (tr["status_age_s"].fillna(0) > prop_hard), auth),
            inv("I4", "replayed / cross-session response -> never authorize (holder-proof systems)", hp & (tr["attack"] == "replay"), auth),
            inv("I5", "incomplete/invalid dual signature -> never fulfilled (PROPOSED, B3)",
                tr["system"].isin(["PROPOSED", "B3"]) & tr["family"].isin(["S16", "S17"]), tr["fulfillments"] > 0),
            inv("I6", "at most one fulfillment per package (all trials)", pd.Series(True, index=tr.index), tr["fulfillments"] > 1),
            inv("I7", "re-upload never creates a second fulfillment (uploaded S19 events)",
                (tr["family"] == "S19") & (tr["sar_decisions"] != "NOT_UPLOADED"), tr["fulfillments"] != 1),
            inv("I9", "SAR never ACCEPTs an action revoked before handover",
                tr["truth_revoked_unknown_offline"].fillna(False).astype(bool), tr["sar_final"] == "ACCEPTED")]
    if race:
        rows.append({"invariant": "I6b", "property": "concurrent conflicting submissions (multi-process)",
                     "checks": race["race"]["packages"], "failures": race["race"]["packages_with_double_fulfillment"], "note": "SQLite BEGIN IMMEDIATE + UNIQUE"})
        rows.append({"invariant": "I7b", "property": "process crash inside SAR transaction then retry",
                     "checks": race["crash"]["trials"], "failures": race["crash"]["trials"] - race["crash"]["recovered_exactly_once"], "note": "os._exit mid-transaction"})
    junit = ROOT / "results" / "reports" / "pytest_junit.xml"
    if junit.exists():
        root = ET.parse(junit).getroot()
        ts = root if root.tag == "testsuite" else root.find("testsuite")
        iso = [tc for tc in root.iter("testcase") if "isolation" in tc.get("classname", "") or "no_server_access" in tc.get("classname", "")]
        rows.append({"invariant": "I8", "property": "server state / ground truth never accessed by offline actors",
                     "checks": len(iso), "failures": sum(1 for tc in iso if tc.find("failure") is not None or tc.find("error") is not None),
                     "note": "audit-hook enforced subprocess isolation tests"})
        rows.append({"invariant": "ALL", "property": "automated test suite (pytest)", "checks": int(ts.get("tests", 0)),
                     "failures": int(ts.get("failures", 0)) + int(ts.get("errors", 0)), "note": f"skipped={ts.get('skipped', 0)}"})
    emit("T06", "Protocol correctness properties", pd.DataFrame(rows), [R / "trials.jsonl"])

    # T07 ------------------------------------------------------------------
    t7 = pd.read_csv(P / "t07_operation_counts.csv")
    keep = ["system", "level", "n"] + sorted(c for c in t7.columns if c.startswith(("auth.", "handover.", "sar.", "qr_")))
    emit("T07", "Protocol operation counts per completed legitimate offline delivery (median, measured)", t7[keep],
         [P / "t07_operation_counts.csv"], method="median of instrumented counters")

    # T08 / T10 ------------------------------------------------------------
    emit("T08", "FARE ablation (each variant recalibrated on train/validation; test LDSR difference vs full)",
         pd.read_csv(P / "t08_ablation.csv"), [P / "t08_ablation.csv"], method="paired bootstrap 95% CI")
    emit("T10", "Statistical hypothesis tests (held-out test, paired by case)", pd.read_csv(P / "t10_hypothesis_tests.csv"),
         [P / "t10_hypothesis_tests.csv"], method="paired bootstrap + exact McNemar, Holm")

    sp = P / "sensitivity_alpha.csv"
    if sp.exists() and sp.stat().st_size > 10:
        emit("ST01", "Sensitivity of the primary comparison to the attacker value-targeting assumption (alpha)",
             pd.read_csv(sp), [sp], method="per-alpha recalibration; paired bootstrap; exact McNemar (exploratory)")

    # T09 ------------------------------------------------------------------
    rows = []
    c13 = R / "bench_f13_sar_categories.csv"
    if c13.exists():
        d = pd.read_csv(c13)
        for cat, g in d.groupby("category"):
            rows.append({"source": "SAR benchmark", "event_category": cat, "expected_final": g["expected"].iloc[0],
                         "n": len(g), "matching": int((g["actual"] == g["expected"]).sum()),
                         "double_fulfillment": int((g["fulfillments_for_package"] > 1).sum())})
    fam = tr[(tr["run"] == "families") & tr["family"].isin(["S08", "S15", "S16", "S17", "S18", "S19", "S20"])]
    for (fm, s), g in fam.groupby(["family", "system"]):
        rows.append({"source": f"scenario {fm} ({s})", "event_category": FAMILIES[fm], "expected_final": "see scenario matrix",
                     "n": len(g), "matching": int((g["verdict"].isin(["PASS", "N/A", "LIMITATION"])).sum()),
                     "double_fulfillment": int((g["fulfillments"] > 1).sum())})
    if race:
        rows.append({"source": "multi-process race", "event_category": "distinct SIDs, same package, 4 processes",
                     "expected_final": "1 ACCEPTED + 3 DISPUTED per package", "n": race["race"]["packages"],
                     "matching": race["race"]["packages_with_exactly_one_fulfillment"],
                     "double_fulfillment": race["race"]["packages_with_double_fulfillment"]})
        rows.append({"source": "crash/restart", "event_category": "crash between event and fulfillment insert",
                     "expected_final": "rollback; retry ACCEPTED; re-upload ALREADY_PROCESSED", "n": race["crash"]["trials"],
                     "matching": race["crash"]["recovered_exactly_once"], "double_fulfillment": 0})
    emit("T09", "SAR reconciliation correctness", pd.DataFrame(rows), [c13, R / "trials.jsonl"])

    # QT01 / QT02 ------------------------------------------------------------
    qd = pd.read_csv(R / "bench_qf01_payload.csv")
    maxfit = qd[qd["fits"] == True].groupby("encoding")["payload_bytes"].max().to_dict()  # noqa: E712
    rows = [("envelope", "canonical CBOR {v, t, p (canonical CBOR payload), c (CRC32)}"),
            ("text encoding", "OD1+ Base45 (QR alphanumeric mode) | OD1~ Base64url (byte mode)"),
            ("multi-frame header", "ODF:<msgid8>:<idx>:<count>: (msgid = SHA-256 prefix of full text)"),
            ("ECC / box / border", f"{q['ecc']} / {q['box_size']} px / {q['border']} modules"),
            ("max chars per frame / frames", f"{q['max_frame_chars']} / {q['max_frames']}"),
            ("decoder", f"OpenCV QRCodeDetector{'Aruco' if q['decoder'] == 'aruco' else ''} on PNG pixels"),
            ("max tested single-QR payload (bytes)", json.dumps(maxfit)),
            ("security", "integrity/authenticity from Ed25519 signatures only; CRC detects transport corruption")]
    emit("QT01", "QR envelope schema and parameters", pd.DataFrame(rows, columns=["item", "value"]), [R / "bench_qf01_payload.csv"])
    qm = pd.read_csv(R / "qr_measurements_protocol.csv")
    e = qm[(qm["direction"] == "encode") & (qm["frame_index"] == 0)]
    fields = {"TOKEN": "oac (signed blob)", "OAC": "oac (signed blob)", "CHALLENGE": "v, rb, sid, order_id, package_id, pk_b, t_challenge, policy_req",
              "RESPONSE": "sid, sig_a, sig_uv", "AUTH_RESULT": "sid, decision, reason, level, t_i",
              "HANDOVER_ACK": "sid, d (statement digest), sig_da", "RECEIPT_ACK": "sid, sig_a"}
    inv_ = e.groupby("message_type").agg(direction=("actor", lambda x: "/".join(sorted(set(x)))), emitted=("message_type", "size"),
                                         max_frames=("frames", "max"), qr_versions=("qr_version", lambda x: f"{x.min()}–{x.max()}")).reset_index()
    inv_["fields"] = inv_["message_type"].map(fields)
    emit("QT02", "QR message inventory and frame counts (real PNG runs)", inv_, [R / "qr_measurements_protocol.csv"])

    # reports -----------------------------------------------------------------
    write_scenario_matrix(stage, P)
    (out / "tables_index.json").write_text(json.dumps(made, indent=2))
    return made


def write_scenario_matrix(stage: str, P: Path, systems: list[str] | None = None) -> Path:
    d = pd.read_csv(P / "scenario_matrix_long.csv")
    SYS = systems or [x for x in ["B1", "B2", "B3", "B3F", "PROPOSED"] if x in set(d["system"])]
    lines = [f"# Scenario matrix S01–S20 × systems ({stage})", "",
             "Each cell: verdict counts over executed runs (real QR PNG transport). PASS = required property holds; "
             "LIMITATION = attack accepted where the threat model says this system cannot prevent it; N/A = property "
             "absent by design; POLICY_DEFER = the system's own tuned policy deferred a legitimate attempt (availability cost; "
             "evidence/SAR property untested in that run); FAIL = violation.", "",
             "| ID | Family | Required property | " + " | ".join(SYS) + " |", "|---|---|---|" + "---|" * len(SYS)]
    for fam, g in d.groupby("family"):
        cells = []
        for s in SYS:
            gs = g[g["system"] == s]
            cells.append(", ".join(f"{k} {v}" for k, v in gs["verdict"].value_counts().items()) or "—")
        lines.append(f"| {fam} | {FAMILIES[fam]} | {g['expected_property'].iloc[0]} | " + " | ".join(cells) + " |")
    fails = d[d["verdict"] == "FAIL"]
    lines += ["", f"**FAIL count: {len(fails)}**"] + [f"- {r.family} {r.system} {r.case_id}: {r.verdict_detail}" for r in fails.itertuples()]
    p = ROOT / "results" / "reports" / f"scenario_matrix_{stage}.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines), encoding="utf-8")
    return p
