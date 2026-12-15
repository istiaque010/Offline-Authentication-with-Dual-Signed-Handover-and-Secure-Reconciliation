# Data dictionary

## Scenario manifest rows (`data/manifests/<stage>_{mix,families,f04,f07}.jsonl`)
| Field | Meaning |
|---|---|
| case_id, family, seed, split | identity, scenario family (S01–S20, MIX, F04, F07), workload seed, train/validation/test (hash of case_id) |
| customer_id, courier_id, order_id, package_id | provisioning identities (synthetic) |
| value_krw, value_band, device_class | package value (synthetic KRW), band (low ≤ 50k < medium ≤ 500k < high), customer device class (uv / software) |
| t_order, t_outage_start, outage_h, elapsed_s, snapshot_lag_s | times (s, scenario epoch 1.8e9) |
| t_status, t_decision, t_reconnect, true_status_age_s | derived times |
| clock_skew_s, clock_unc_s, trusted_clock | Bob's clock reading model |
| attack, uv_compromised | attacker presenter type, and whether the stolen key set includes skA_uv |
| revocation, revocation_reason, revocation_at | authoritative revocation timeline (server only) |
| physical_handover, alice_withholds_ack, tamper_dshr, duplicate_uploads, server_restart, conflict_sessions | perturbations |
| **truth_unauthorized, truth_revoked_unknown_offline** | evaluator-only ground truth; never given to actors |

## Trial rows (`results/raw/<stage>/trials*.jsonl`)
| Field | Meaning |
|---|---|
| system, run, transport | B1/B2/B3/PROPOSED; explore / confirm / families / f04 / f07 / sens*; png or bypass |
| decision, reason, fare_level, risk | offline decision (Bob), reason code, FARE level, FARE score |
| pre_decision, pre_reason, status_age_s, has_uv, clock_unc_s, failed_attempts, online | inputs recorded for decision replay |
| probe_sig_ok, probe_uv | measurement-only probe outcome (explore runs) |
| handover_state, n_events | handover evidence state and number of queued events |
| sar_decisions, sar_reasons, sar_final, fulfillments, sar_latency_ms | reconciliation outcomes (`|`-separated per upload) and the authoritative fulfillment count for the package |
| t_oac_ms, t_auth_ms, t_handover_ms, t_sar_ms, t_total_ms | measured software latency (bypass runs exclude QR) |
| ops | measured Ed25519 sign/verify and SHA-256 counts and QR exchanges per phase |
| verdict, verdict_detail, expected_property | scenario-family invariant evaluation |

## Other raw files
- `qr_measurements_protocol.csv`: per-frame encode/decode records from real PNG runs.
- `bench_*.csv` / `bench_sar_race_crash.json`: benchmarks.
- `timings.csv`, `reconciliation_protocol.csv`: contract extracts.

## Actor databases (`runtime/…`)
The schemas are in `src/offline_delivery/storage/schema_{server,alice,bob}.sql`.
