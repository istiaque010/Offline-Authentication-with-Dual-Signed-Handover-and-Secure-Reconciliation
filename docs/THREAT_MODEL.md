# Threat model and simulation assumptions

## Parties and trust
- **Server:** trusted issuer and authoritative state.
- **Bob:** honest courier device, except in S17, where a malicious courier edits a signed record.
- **Alice:** honest recipient device.
- **Mallory:** attacker. It holds only what the scenario grants it.

## Attacker capabilities by family
| Attack | Capability | Expected result |
|---|---|---|
| forged (S09) | observed OAC QR; edits `pk_a`, keeps the issuer signature | rejected by every system |
| impersonation (S10) | observed OAC QR, no `skA` | B1 accepts (bearer token, a limitation); others reject |
| replay (S11) | observed OAC QR + response QR photographed during an earlier aborted visit | B1 accepts; holder-proof systems reject (SID mismatch) |
| substitution (S12) | own valid OAC for another package assigned to the same courier | rejected (package binding) |
| compromise (S13) | copy of `skA`; copy of `skA_uv` with p = 0.10 | accepted unless step-up is required and `skA_uv` was not stolen (then DEFER) |
| relay (S14) | live forwarding of QR images to and from the real Alice | accepted by all (no proximity claim) |
| revocation (S08) | order cancelled / courier reassigned / account compromise reported after Bob's last snapshot | unknowable offline; SAR → DISPUTED |
| tamper (S17) | malicious courier changes `t_i` after signing and re-seals the upload | DSHR/B3: SAR rejects; B1/B2 basic receipt: undetectable (limitation) |
| duplicate / conflict (S19/S20) | re-uploads across server restart; two distinct sessions for one package | idempotent; exactly one fulfillment; the second is DISPUTED |

## Operational-mix generator (main benchmark) — ASSUMPTIONS (`config/scenarios.yaml`)
- Outage duration uniform over {0, 0.5, 1, 2, 4, 8, 12, 24} h; decision time uniform within the outage.
- Bob's snapshot lag uniform over {0, 15, 30, 60, 120, 240, 480} min. This is independent of outage duration, so F04 isolates staleness.
- P(attack) = 0.20 · (value/median)^α / E[(V/median)^α], with α = 1; the sensitivity analysis uses α ∈ {0, 1, 2}.
- Attack mix: forged 10 %, impersonation 20 %, replay 10 %, substitution 10 %, compromise 40 %, relay 10 %.
- Legitimate orders are revoked at hazard 0.004 / h from order time. Reason mix: cancel 60 %, reassign 20 %, account compromise 20 % (the presenter then holds `skA`).
- Device class: 60 % of customers have a UV-capable device. The class is fixed per customer.
- Clock skew is uniform within ±60 s; declared uncertainty is 0–300 s.

These numbers are not empirical. Conclusions are conditional on them, and ST01 reports how the primary comparison moves with α.
