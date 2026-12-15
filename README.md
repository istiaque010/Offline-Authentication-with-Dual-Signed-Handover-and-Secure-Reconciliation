# Offline Authentication with Dual-Signed Handover and Secure Reconciliation

Research prototype, experiment pipeline and formal model for the article

> **Offline Authentication with Dual-Signed Handover and Secure Reconciliation for E-Commerce Delivery Systems**
> Istiaque Ahmed, Ikechi Saviour Igboanusi, Dong-Seong Kim (manuscript, 2026).

The code lets a courier hand over a prepaid parcel safely while **neither the courier's nor the recipient's phone can
reach the server**, and lets the server settle the outcome correctly once connectivity returns. Everything runs on
one PC: the phones and the server are simulated as isolated actors, and every QR message is a real PNG image that is
encoded and decoded from pixels.

This repository contains everything needed to rerun the experiments and check the numbers reported in the article:
the implementation, the unit and integration tests, all configurations and seeds, the processed results with their
provenance records, and the ProVerif models with their outputs.

---

## Contents

1. [What is implemented](#1-what-is-implemented)
2. [Requirements and installation](#2-requirements-and-installation)
3. [Quick start (about 5 minutes)](#3-quick-start-about-5-minutes)
4. [Reproducing the article](#4-reproducing-the-article)
5. [Repository layout](#5-repository-layout)
6. [Determinism and what cannot be reproduced bit-for-bit](#6-determinism-and-what-cannot-be-reproduced-bit-for-bit)
7. [What is not in this repository](#7-what-is-not-in-this-repository)
8. [Scope and limitations](#8-scope-and-limitations)
9. [Citation and license](#9-citation-and-license)

---

## 1. What is implemented

### The framework (five mechanisms)

| Mechanism | Purpose | Code |
|---|---|---|
| **OAC** (Offline Authorization Capsule) | Issuer-signed credential stating what the platform authorized for one order, package, recipient and courier | `protocol/oac.py` |
| **Signed offline policy + FARE** (Freshness-Aware Risk Engine) | Limits offline decisions: hard checks, status-age limit, mandatory assurance floor (second factor) and a risk score | `protocol/policy.py`, `protocol/fare.py` |
| **AOAP** (Adaptive Offline Authentication Protocol) | Session-bound Ed25519 challenge-response proving possession of the recipient's key, with step-up to a second factor | `protocol/aoap.py` |
| **DSHR** (Dual-Signed Handover Record) | Recipient and courier both sign a statement bound to the order, package, session and authentication transcript | `protocol/dshr.py` |
| **SAR** (Server-Authoritative Reconciliation) | After reconnection: verifies evidence, removes duplicates, resolves conflicts, adjudicates revocation by the signed handover time, and fulfills each package at most once (atomic, idempotent, crash-safe) | `actors/server.py` |

All paths are relative to `src/offline_delivery/`.

### Baselines

| ID | Design |
|---|---|
| B1 | Static signed bearer QR code |
| B2 | Signed credential + challenge-response (holder proof) |
| B3 | Fixed freshness rule, tuned (single-signed receipt) |
| B3F | Strong fixed-rule comparator: fixed status-age limit + fixed second-factor rule |

Reconciliation is compared with naive, event-idempotent, upload-time-checking and uniqueness-only designs.

### Simulation

- **Actors.** Server, Alice (recipient), Bob (courier) and Mallory (attacker), each with its own directory and SQLite
  database. They can run as separate operating-system processes; an audit hook denies the phones any access to server
  state while offline (`actors/isolation.py`).
- **QR channel.** Messages are canonical CBOR, Base45-encoded into real QR PNG images and decoded with OpenCV, with
  multi-frame transfer and optional image degradation (`transport/`).
- **Cryptography.** Ed25519 signatures over `TAG || 0x00 || payload`, SHA-256, canonical CBOR, with fixed test vectors
  (`crypto/`, `docs/CRYPTO_SPEC.md`, `docs/test_vectors.json`).
- **Workloads.** Seeded synthetic generators for orders, outages, revocations, attacks and scenarios S01-S20
  (`data/`, `scenarios/`, `config/workload.yaml`).

---

## 2. Requirements and installation

- Python **3.11 or newer** (the reported runs used Python 3.12.10 on Windows 11, 24 logical CPUs, 64 GB RAM).
- No GPU, network access, phone or cloud service is needed.
- Optional: [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/) to rerun the formal model.

```bash
git clone https://github.com/istiaque010/Offline-Authentication-with-Dual-Signed-Handover-and-Secure-Reconciliation.git
cd Offline-Authentication-with-Dual-Signed-Handover-and-Secure-Reconciliation

python -m venv .venv
# Windows:      .venv\Scripts\activate
# Linux/macOS:  source .venv/bin/activate
pip install -r requirements.txt     # exact versions used for the reported results
pip install -e ".[test]"
```

`requirements.txt` pins the exact package versions of the reported runs; `pyproject.toml` gives the minimum versions.

---

## 3. Quick start (about 5 minutes)

```bash
pytest -q                                                        # unit, integration, adversarial and performance smoke tests
python -m offline_delivery.cli demo --scenario S02 --qr-mode png --show-artifacts
python -m offline_delivery.cli test-scenarios --all --qr-mode png   # scenarios S01-S20 with their invariants
```

The demo runs one complete offline delivery: credential issuance while online, an outage, QR-based authentication and
dual-signed handover between the simulated phones, and reconciliation at the server after reconnection. With
`--show-artifacts` it prints every signed message. Add `--hosting subprocess` to run each actor in its own process.

`python tasks.py all` (or `make all` on POSIX shells) runs tests, demo, scenarios and the pilot and main stages in one go.

---

## 4. Reproducing the article

### 4.1 Stages

The evaluation was run in stages. Each stage writes to its own folders (`results/{raw,processed,tables,figures}/<stage>/`)
and never modifies earlier stages. Seeds and parameters are in `config/` (mainly `config/experiment_plan.yaml`,
`config/study3_v7.yaml`, `config/study4_v8.yaml`); every evaluation stage uses seeds that no earlier stage used.

| Stage | What it does | Command | Reference run time |
|---|---|---|---|
| `pilot`, `main` | First confirmatory study, component benchmarks, QR overhead | `python -m offline_delivery.cli experiment --stage main` | pilot about 4 min |
| `v2` | Policy calibration, revocation-enriched sets, SAR scaling to 10^5 queued events | `python -m offline_delivery.cli experiment --stage v2` | |
| `v3` | Key-compromise constraint, signed assurance floor, mechanism ablation | `python -m offline_delivery.cli experiment --stage v3` | about 40 min |
| `v4` | Confirmatory test of the frozen policies on fresh cases (no calibration) | `python -m offline_delivery.cli experiment --stage v4` | about 30 min |
| `v6` | Scenario evaluation under normal, disrupted and adversarial conditions | `python -m offline_delivery.cli experiment --stage v6` | about 45 min |
| `v7a`, `v7b` | Signature-only comparison of handover evidence; reconciliation judged by an independent oracle | `python scripts/reproduce_frozen_stage.py study3` | |
| `v8a`, `v8b` | Uncertainty-aware revocation adjudication; risk score vs. fixed rule | `python scripts/reproduce_frozen_stage.py study4` | |

After a run of stages `pilot`, `main`, `v2`, `v3`, `v4` or `v6`:

```bash
python -m offline_delivery.cli report --stage <stage>          # tables and figures from the processed results
python -m offline_delivery.cli verify-results --stage <stage>  # consistency checks on the stage's artifacts
```

For stages v7 and v8:

```bash
python scripts/analyse_study3.py v7a v7b
python scripts/run_study4.py analyse v8a v8b
```

Later stages read frozen inputs from earlier ones (for example, `v4` asserts that its policies equal
`results/processed/v3/calibration.json`, and `v8b` uses `results/processed/v8b_calibration/calibration.json`). These
files are included, so each stage can be rerun on its own.

### 4.2 Where each table and figure of the article comes from

| Article item | Content | Stage | Processed input in this repository |
|---|---|---|---|
| Table IV | Attack success rate by system | v6 | `results/figures/v6/X02_data.csv` |
| Table V | Mechanism ablation | v3 | `results/tables/v3/WT04.csv`, `results/figures/v3/W06_data.csv` |
| Table VI | Pre-registered hypothesis tests | v4, v8b | `results/processed/v4/hypothesis_tests_v4.csv`, `results/processed/v8b/hypothesis_tests_v8b.csv` |
| Table VII | Reconciliation judged by the independent oracle | v7b | `results/processed/v7b/metrics_total.csv`, `metrics_by_stratum.csv`, `order_sensitivity.csv`, `crash_recovery.csv` |
| Table VIII | Uncertainty-aware adjudication | v8a | `results/processed/v8a/metrics_total.csv`, `metrics_by_stratum.csv` |
| Table IX | Communication and computation overhead | main, v6 | `results/figures/main/F09_data.csv`, `results/processed/v6/latency_end_to_end_v6.csv`, `record_bytes_v6.csv` |
| Fig. 3 | Dual- vs. single-signed evidence | v7a | `results/processed/v7a/attack_rates.csv`, `attribution_summary.csv`, `honest_control.csv` |
| Fig. 4 | Security-availability trade-off | v4 | `results/processed/v4/metrics_v4.csv`, `exploratory_b3f_limit_sweep.csv` (exploratory) |
| Fig. 5 | Delivery completion under outages | v6 | `results/figures/v6/X01_data.csv` |
| Fig. 6 | Reconciliation vs. upload delay | v6 | `results/figures/v6/X03_data.csv` |
| Fig. 7 | Reconciliation by stratum | v7b | `results/processed/v7b/metrics_by_stratum.csv` |
| Suppl. Table SI | Reconciliation correctness under conflicts and duplicates | v6 | `results/processed/v6/conflicts_v6.csv` |
| Suppl. Fig. S1 | SAR throughput and batch size | v2 | `results/figures/v2/V07_data.csv`, `V08_data.csv` |
| ProVerif results | Authentication, record integrity, mutation tests | - | `formal/results/*.txt` |

Tables I-III of the article (related work, threats, experimental configuration) are descriptive and are not generated
from results. Item numbers refer to the submitted manuscript and may change in the published version.

### 4.3 Pre-registered stages v7 and v8

Stages v7a/v7b (Study 3) and v8a/v8b (Study 4) were frozen before any evaluation seed was used: the SHA-256 of every
file that defines them (code, configuration, plan) was recorded in `freeze/STUDY3_FREEZE.json` and
`freeze/STUDY4_FREEZE.json`.

- The original drivers `scripts/run_study3.py` and `scripts/run_study4.py` are kept unchanged, because they are
  themselves frozen files. Their `eval` command needs the study-plan documents, which are not published.
- `scripts/reproduce_frozen_stage.py` runs the same evaluation. It first checks every published frozen file against
  the freeze record and stops if any differs, so the code that runs is byte-identical to the frozen code.

```bash
python scripts/reproduce_frozen_stage.py check     # verify the hashes only
python scripts/reproduce_frozen_stage.py study3    # v7a + v7b
python scripts/reproduce_frozen_stage.py study4    # v8a + v8b
```

To keep these hashes valid, the repository stores all files byte-for-byte (`.gitattributes`: `* -text`). Do not
re-save frozen files with an editor that changes line endings.

### 4.4 Formal verification (ProVerif)

```bash
cd formal
bash run_all.sh            # uses `proverif` on PATH, or set PROVERIF=/path/to/proverif
```

`formal/README.md` describes the model, the abstractions, every query and its result. The recorded outputs are in
`formal/results/`. Each model finishes in a few seconds.

### 4.5 Checking the reported numbers without rerunning

All processed results behind the article are committed. To compare a rerun with the recorded results, run the stage
and inspect the differences:

```bash
git diff --stat results/
```

`results/provenance/manifest_<stage>.json` records, for each stage, the environment, the configuration hashes and the
hashes of the case manifests and raw artifacts. `docs/artifacts/*SHA256SUMS*.txt` hold the SHA-256 of the large raw
files that are not in this repository (see Section 7).

---

## 5. Repository layout

| Path | Content |
|---|---|
| `src/offline_delivery/crypto/` | Ed25519, SHA-256, canonical CBOR profile, test vectors |
| `src/offline_delivery/protocol/` | OAC, signed policy, status and assignment, FARE, AOAP, DSHR, message formats |
| `src/offline_delivery/transport/` | Envelope, Base45, QR PNG codec, multi-frame transfer, image degradation, offline channel |
| `src/offline_delivery/actors/` | Server (including SAR), Alice, Bob, attacker, orchestration, process isolation |
| `src/offline_delivery/baselines/` | Capability profiles B1, B2, B3, B3F and the proposed design |
| `src/offline_delivery/storage/` | SQLite schemas and repositories for server and devices |
| `src/offline_delivery/data/`, `scenarios/` | Seeded workload generators; scenarios S01-S20 with invariants |
| `src/offline_delivery/experiments/` | Stage runners (`v2.py` … `v8.py`), calibration, replay, metrics, statistics, benchmarks, oracle, analyses |
| `src/offline_delivery/reporting/` | Tables, figures, manifests and verification for each stage |
| `src/offline_delivery/cli.py` | Command-line entry point (`python -m offline_delivery.cli --help`) |
| `tests/` | Unit, integration, adversarial and performance smoke tests (pytest) |
| `config/` | All parameters and seeds |
| `scripts/` | Drivers for stages v7/v8, dataset and database setup, artifact verification |
| `freeze/` | Freeze records (SHA-256) of the pre-registered stages v7 and v8 |
| `formal/` | ProVerif models, recorded outputs and run script |
| `results/processed/` | Processed results of every stage (the numbers behind the article) |
| `results/tables/`, `results/figures/` | Generated tables; data behind every figure (`*_data.csv`) |
| `results/raw/` | Small raw outputs (benchmarks, QR measurements, seeds); large raw files are regenerated |
| `results/provenance/` | Environment and hash manifests per stage |
| `docs/` | Cryptographic specification, protocol messages, threat model, data dictionary, experiment protocol, limitations |

---

## 6. Determinism and what cannot be reproduced bit-for-bit

- **Fixed by seed:** workloads, scenario and case manifests, attack choices, bootstrap resampling and QR image
  degradation.
- **Fresh in every run:** cryptographic keys and nonces come from the operating system's random generator, so
  signatures differ between runs. No decision depends on key values; the pipeline checks this by replaying recorded
  cases and requiring identical decisions.
- **Machine-dependent:** latencies, throughputs and concurrency interleavings. The throughput figures in the article
  come from one run per setting on one PC and do not generalize. The invariants of concurrent reconciliation (for
  example, at most one fulfillment per package) are deterministic and are tested.

---

## 7. What is not in this repository

- **Large per-case raw outputs** (about 3.5 GB of trial logs and per-case CSV files) and **generated case manifests**
  (`data/`, about 570 MB). They are regenerated by the stage commands above; `docs/artifacts/*SHA256SUMS_original.txt`
  lists their SHA-256 so a regenerated file can be checked against the original.
- **Rendered figure files** (PNG/PDF). The data behind each figure is kept as `*_data.csv`, and
  `python -m offline_delivery.cli report --stage <stage>` redraws them.
- **Study-plan documents.** Some comments in the code and configuration refer to `docs/plans/...` or
  `docs/DECISIONS.md`; these internal documents are not published. The freeze records in `freeze/` still let you
  verify that the published code is the frozen code.
- **ProVerif itself**, which must be installed separately.
- **Manuscript sources.**

---

## 8. Scope and limitations

This is a research prototype, not a production system. Please read `docs/LIMITATIONS.md` before citing any result.
In short:

- Phones, server, network and QR camera are **simulated on one PC**; there is no mobile application, NFC, BLE,
  hardware-backed key storage or real payment.
- Workloads, outages, attacks and revocations are **synthetic**; no real platform data is used.
- The protocol authenticates **possession of a key in a session**, not physical presence: relay attacks remain possible,
  and revocations issued after the courier's last synchronization are detected only after the handover.
- The second factor is simulated and is not secure hardware.

---

## 9. Citation and license

If you use this code, please cite the article (citation details will be added after publication):

```bibtex
@unpublished{ahmed2026offline,
  author = {Ahmed, Istiaque and Igboanusi, Ikechi Saviour and Kim, Dong-Seong},
  title  = {Offline Authentication with Dual-Signed Handover and Secure Reconciliation for E-Commerce Delivery Systems},
  note   = {Manuscript},
  year   = {2026}
}
```

Machine-readable citation metadata is in `CITATION.cff`.

Released under the [MIT License](LICENSE).
