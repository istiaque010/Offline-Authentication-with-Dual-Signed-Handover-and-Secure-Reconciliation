# Experiment protocol

## Stages (`config/experiment_plan.yaml`)
| Stage | Mix cases | Seeds | Purpose |
|---|---|---|---|
| debug | 200 | 11 | pipeline correctness |
| pilot | 2,000 | 101, 102 | design check; led to a revision of the analysis plan before the main stage |
| main | 20,000 per system (80,000 system-attempts) | 1001–1003 | confirmatory |

## Pipeline per stage (`offline_delivery.experiments.runner.run_stage`)
1. **Manifests.** Seeded mix, S01–S20 fixtures, F04 factorial (7 lag levels × 400; outage 2 h and elapsed 30 min fixed), F07 set (3 assurance conditions × 300 compromise attacks). SHA-256 hashes are recorded.
2. **Explore.** Each system executes each mix case (bypass transport, measurement probe).
3. **Calibrate** on train (40 %) and validation (20 %) only; `assert_no_test` enforces this.
   - FARE: simplex weight grid with step 0.1 (286 vectors) × 253 threshold pairs; the top 10 on train go to validation selection.
   - B3: age limit 0–24 h in 15-min steps.
   - B3F: the same age grid × {value-floor, always} step-up rule.
   - Objective (fixed in advance): maximise LDSR subject to UAR ≤ τ, with τ ∈ {0.05 (primary), 0.02, 0.10}. Ties go to lower UAR, then lower deferral.
4. **Confirm.** Test split (40 %) re-executed end to end with the tuned configurations; replay is checked against these decisions.
5. **Designed sets** F04 and F07 executed with the tuned configurations.
6. **Families** S01–S20 × 4 systems over **real PNG QR**.
7. **Sensitivity** (ST01): new mixes at α ∈ {0, 1, 2}, recalibrated, test comparison.
8. **Benchmarks:**
   - F09: component microbenchmarks.
   - F10: 1–16 concurrent worker processes.
   - F12: SAR over 10²–10⁵ queued events.
   - F13: SAR latency by category.
   - Race: 4 processes submit distinct SIDs for the same package.
   - Crash: the process is killed inside the SAR transaction.
   - F14: queue storage.
   - QF01–QF03: QR benchmarks.

## Metrics (offline attempts unless stated)
UAR, LDSR, LDSR_final, deferral (all / legit / unauth), false rejection and revocation exposure, as defined in `experiments/metrics.py`. Proportions get Wilson 95 % CIs. When zero events are observed, a one-sided Clopper–Pearson upper bound is reported.

## Pre-registered inference (T10; revised after the pilot, before the main stage)
- **Primary:** frontier LDSR(PROPOSED) − LDSR(B3) at test UAR ≤ 0.05.
  - The frontier is the maximum LDSR over the method's policy sweep (FARE thresholds with the validation-selected weights; B3 age limits) subject to UAR ≤ τ.
  - It is computed on the held-out test split. A stratified (by workload seed) case bootstrap with 2,000 resamples **re-maximises the frontier in each resample**, which accounts for the selection.
  - The p-value is a two-sided bootstrap percentile.
- **Key secondary:** the same comparison vs **B3F**, which isolates risk adaptivity from the availability of an independent-assurance channel. The same comparisons are also run at τ = 0.02 and 0.10.
- **Secondary (deployment realism):** validation-selected operating points evaluated once on test. Test UARs are reported because they are not matched. The test is a paired bootstrap CI plus an exact McNemar p.
- **Multiplicity:** Holm across all frontier and operating-point comparisons.
- **Exploratory:** the UAR difference at the selected points (the direction stated before the study), and the α sensitivity analysis.
- **Resampling unit:** the case. Each case is an independent order with its own workload draw, and B3 and PROPOSED are paired on case_id.

## v0.2 stage `v2` (pipeline `offline_delivery.experiments.v2.run_stage_v2`)

The plan was fixed in `config/experiment_plan.yaml` (`v2:`) before execution. Everything above still describes stages `debug`, `pilot` and `main`.

**Datasets** (all synthetic, seeded):

| Set | Cases | Purpose | Split use |
|---|---|---|---|
| MIX | 19,998 (seeds 1001–1003) | Operational mix, **identical to v0.1 `main`** (hash-checked) | train → weights; validation → selection; test → evaluation |
| REV | 40,000 (seeds 2001–2004, revocation hazard 0.05 h⁻¹) | Estimates revocation exposure | same split roles |
| F04 | 7 × 1,500 (same seed as v0.1) | Staleness factorial (outage 2 h, elapsed 30 min) | evaluation only |
| CORR | 10 × 600 | Correlated key + second-factor compromise on UV devices | evaluation only |
| SENS | 17 × 6,000 | One-assumption-at-a-time sensitivity conditions | evaluation only; **policies frozen** |
| S01–S20 | 10 per family | Real QR PNG property checks | evaluation only |

**Calibration** (train/validation only; `assert_no_test`):
- PROPOSED v0.2 searches 1,001 five-feature weight vectors × 7 status-age limits × 253 threshold pairs. The top 10 weight vectors are chosen on train and the final configuration on validation.
- B3F searches age limit × {value-floor, always}, and B3 searches age limit; both select on validation.
- Every (τ, ε) ∈ {2, 5, 10 %} × {5, 10, 20, 35, 50 %, none} cell is calibrated.
- Feasibility uses one-sided 95 % Wilson upper bounds of UAR (MIX) and exposure (REV).
- Ties go to lower UAR, then lower exposure, then lower deferral.
- `GridEvaluator` scores all threshold pairs at once and equals decision replay exactly (unit-tested).

**Execution.**
- **Confirm:** MIX-test and REV-test are re-executed end to end by B1, B2, B3, B3F, PROPOSED and PROPOSED_v01 at the primary cell (τ = 5 %, ε = 10 %). Replay of the explore evidence must reproduce every decision.
- **Designed sets and SENS:** executed by all six systems.
- **Families:** executed by five systems over real QR PNG.

**Metrics.**
- Revocation exposure = authorized share of offline attempts whose order was revoked after the last signed snapshot and before the decision.
- Value-weighted exposure = the KRW share of those orders that was authorized.
- Other metrics are as in §3.

**Inference.**
- **Confirmatory family** (Holm), at the primary cell on executed decisions, paired by case:
  - H1 (primary): LDSR PROPOSED − B3F.
  - H2: LDSR PROPOSED − B3.
  - H3: exposure PROPOSED − PROPOSED_v01, on REV-test.
  - H4: LDSR PROPOSED − PROPOSED_v01, the availability cost.
  - Each test reports a stratified case bootstrap 95 % CI (2,000 resamples) and an exact McNemar p.
- **Secondary family** (Holm): P − B3F at the other 17 cells, by replay.
- **Sensitivity family** (Holm): P − B3F per condition.
- **Exploratory:** the ablation (each variant re-calibrated) and the grids.
