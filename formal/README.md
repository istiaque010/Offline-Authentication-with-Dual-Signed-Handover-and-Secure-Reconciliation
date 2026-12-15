# Formal model of the offline handover protocol (ProVerif)

This folder holds a symbolic (Dolev-Yao) model of the offline handover protocol in
ProVerif: OAC issuance, AOAP challenge-response (M1-M4), the dual-signed handover record
(M5, DSHR) and the server's cryptographic checks at reconciliation (SAR). The model was
written from the code, not from the paper; where they differ, the code was followed (see
"Code facts the model follows" below).

## Tool

- ProVerif **2.05**, from the official site https://bblanche.gitlabpages.inria.fr/proverif/
  (the recorded runs used the Windows binary release `proverifbin2.05.tar.gz`,
  SHA-256 `7b402ce05343e8819c8f05b871105c06d96d5c86556035fa3db4ad24c0820a32`).
  ProVerif is not redistributed here; install it (binary release or `opam install proverif`).
- `results/proverif_version.txt` records the version banner of the recorded runs.

## How to run

```bash
cd formal
bash run_all.sh                       # runs all four models, writes results/*.txt
PROVERIF=/path/to/proverif bash run_all.sh   # if proverif is not on PATH
# or one model:
proverif handover.pv > results/handover.txt
```

Each model finishes in about 1-3 s on a desktop PC (unbounded sessions; no bounding or
query splitting was needed). `results/run_all_summary.txt` lists every `RESULT` line.

## Files

| File | Content |
|---|---|
| `handover.pv` | Main model. Each process names the code function it models. |
| `handover_leaked_ska.pv` | Variant: an honest recipient's `sk_A` may be stolen (negative result). |
| `handover_no_sid.pv` | Mutation: SID removed from the signed challenge digest `m`. |
| `handover_no_nonce.pv` | Mutation: `r_B` and SID removed from `m` (static response). |
| `results/*.txt` | Raw ProVerif output of every run (with attack traces for false queries). |
| `run_all.sh` | Runs all models. |

## What is modelled

- **Parties.** One honest server (key `sk_S`); unboundedly many honest recipients and
  honest couriers, each running unboundedly many sessions; unboundedly many **dishonest
  customers** and **dishonest couriers** that are registered with the server, can be
  assigned orders, and whose private keys the attacker holds (events `CorruptA`,
  `CorruptB`). The server issues each fresh order/package to any registered
  (recipient, courier) pair, honest or dishonest.
- **Attacker.** Full Dolev-Yao control of the QR channel and of the provisioning/upload
  network: read, replay, inject, reorder, drop. OACs and signed assignments are public.
- **Messages** (code functions in brackets):
  - OAC body `(oac_id, order, pkg, pk_A, pk_B, perm)` signed under tag `OAC-v1`
    (`oac.build_oac`, `server.issue_oac`); assignment `(order, pkg, pk_B, pk_A)` signed
    under `ASSIGN-v1` (`server.assign`).
  - Courier checks (`Bob.begin`, `Bob._mandatory`): OAC signature, assignment signature,
    package, order, courier key, recipient key, permission.
  - M2 challenge `(r_B, SID, order, pkg, pk_B)`; M3 `sigma_A = Sign_skA(AUTH-v1, m)`,
    `m = H(AUTH, r_B, SID, order, pkg, pk_B)` (`aoap.challenge_digest`, `sign_challenge`).
    The recipient answers only a challenge whose order, package and `pk_B` match one of her
    OACs (`Alice.answer_challenge`). The courier accepts only a response carrying its own
    session's SID and a valid `sigma_A` (`Bob.on_response`).
  - M4 `(SID, AUTHORIZED, level, t_i)` is unauthenticated, as in the code.
  - Transcript `h_auth = H(TRANSCRIPT, H(oac), challenge, sigma_A, sigma_UV, level)`,
    statement `(order, pkg, SID, h_auth, t_i, pk_A, pk_B, meaning)`,
    `D = H(HANDOVER, statement)`, `sigma_DA`, `sigma_DB` under tag `DSHR-v1`
    (`dshr.transcript_hash`, `statement`, `statement_digest`). The recipient builds the
    statement from her own record and signs first; the courier rebuilds it from his own
    record, checks `d = D` and `sigma_DA`, then countersigns (`Alice.sign_handover`,
    `Bob.on_handover`).
  - Upload bundle `(pk_B, OAC, challenge, sigma_A, sigma_UV, level, record)` sealed with
    `sk_B` under `UPLOAD-v1` (`Bob.on_handover`).
  - Server checks (`Server._authenticate_upload`, `Server._verify`, PROPOSED/dshr
    profile): uploader is a registered courier and the seal verifies; OAC signature; OAC
    is the issued copy; the server's assignment table names the uploader for that package
    and `oac.pk_B` equals the uploader; challenge binds order, package and `pk_B`;
    `sigma_A` verifies; the statement equals the recomputed one and its `t_i` equals the
    record's; `sigma_DA` and `sigma_DB` verify; `EID = H(EVENT, order, pkg, SID, pk_B)`.
- **Primitives.** Signatures are ideal and **with message recovery** (the attacker learns
  every signed message, which is more than Ed25519 gives; this only strengthens the
  attacker). Hashes are ideal (one-way, collision-free). Canonical CBOR is modelled as
  tuples (unambiguous parsing). Domain tags are distinct constants.

## What is NOT modelled (abstractions and limits)

1. **Time.** No clocks. OAC/assignment validity, status age, the 120 s challenge
   lifetime, trusted-time deferral and the server's `t_i <= now` check are not modelled
   (treated as passing). `t_i` is a fresh value chosen by the courier; the recipient's
   tolerance check `|t_i - local_now| <= tol` is replaced by "accept any `t_i`" (an
   over-approximation). So the model proves *agreement* on `t_i`, never that `t_i` is
   accurate. **Backdating within the tolerance is out of scope.**
2. **Location / relay.** Channels carry no location. A relay (the attacker forwards
   M1-M5 between a remote genuine recipient and a courier) is an ordinary Dolev-Yao trace
   and is *consistent* with every proved property: the properties authenticate key
   possession in a session, not physical presence. Relay resistance cannot be expressed
   in this model and is not claimed.
3. **User-verification second factor.** `sigma_UV` and the step-up gate are not
   modelled (`sig_uv` is a constant "null"; level is a constant on the courier side and
   attacker-chosen elsewhere). The simulated UV gate is not secure hardware anyway.
4. **FARE risk scoring, signed policy and status snapshots, and revocation adjudication**
   (`REVOKED_KNOWN_OFFLINE`, `REVOKED_DURING_OUTAGE`, ...) are not modelled.
5. **Server state.** Event-ID deduplication, the `UNIQUE(package_id)` fulfilment
   constraint, transaction atomicity and crash recovery are database properties, not
   cryptographic ones; they are not modelled. "ServerAccept" means "all cryptographic
   checks of `_verify` pass". Query Q6 shows explicitly that, without that state, a
   captured upload can be accepted twice; "at most one fulfilment per package" rests on
   the database constraint and the tests, not on this model.
6. **Incomplete records, deferrals and rejection paths** are not modelled as outputs
   (an incomplete record has no `sigma_DA` and the server rejects it; the attacker can
   send any such message anyway).
7. **Baselines** (B1, B2, B3 receipt) are not modelled.
8. **Key compromise** is modelled only as (a) dishonest parties from the start and
   (b) theft of an honest recipient's `sk_A` (variant). Server-key compromise, courier-key
   theft from an honest courier, and the honest-enrolment assumption are not explored.
9. **Collusion** between a courier and the genuine recipient is not an attack in this
   model (both sign willingly); proof of physical transfer is not claimed.
10. The model is symbolic: it says nothing about the computational strength of Ed25519 or
    SHA-256, side channels, QR decoding, or implementation bugs outside the modelled logic.

## Results

ProVerif 2.05, unbounded sessions. "true" = proved; "false" = attack trace found (all
false results below are the expected ones). No query returned "cannot be proved".
Disjuncts `|| CorruptA(pk_A)` / `|| CorruptB(pk_B)` exclude parties whose key the attacker
held from the start.

### Main model `handover.pv`

| # | Property | Query (abridged) | Result | Meaning |
|---|---|---|---|---|
| Q0 | Sanity: honest runs complete | `event(CourierAccept)`, `event(CourierSealed)`, `event(ServerAccept)`, `CourierSealed && ServerAccept` reachable | false (= reachable), 4/4 | The model is not vacuous: the full honest run reaches server acceptance. |
| Q1 | Recipient authentication to courier | `CourierAccept(pkA,pkB,o,p,SID,rB) ==> RecipientSigned(pkA,pkB,o,p,SID,rB)` | **true** | If a courier accepts, the holder of `sk_A` answered that same challenge (same `r_B`, SID, order, package, courier). |
| Q1-inj | Replay resistance | same, `inj-event` | **true** | Each courier acceptance matches a distinct recipient response: no response is accepted twice. |
| Q1b | OAC binding | `CourierAccept(pkA,pkB,o,p,..) ==> Issued(o,p,pkA,pkB)` | **true** | The courier only accepts for an (order, package, recipient, courier) tuple the server issued. |
| Q2 | Statement agreement on device (session binding of the record) | `inj CourierSealed(pkA,pkB,o,p,SID,rB,h_auth,t_i) ==> inj RecipientSignedStmt(same)` | **true** | A sealed record was signed by the recipient for the same session, transcript and `t_i`; one per signature. |
| Q3 | Record integrity at server | `ServerAccept(pkA,pkB,o,p,SID,rB,h_auth,t_i) ==> RecipientSignedStmt(same)` | **true** | An accepted record carries exactly the statement the recipient signed (same SID, `h_auth`, `t_i`). |
| Q3b | Server-side authentication | `ServerAccept(..) ==> RecipientSigned(pkA,pkB,o,p,SID,rB)` | **true** | The recipient answered the challenge of that session. |
| Q3c | Issued OAC | `ServerAccept(..) ==> Issued(o,p,pkA,pkB)` | **true** | The record refers to an OAC the server issued for that recipient and courier. |
| Q4 | Courier accountability | `ServerAccept(..,pkB,..) ==> CourierSealed(same) || CorruptB(pkB)` | **true** | An accepted record was countersigned and sealed by the assigned courier (no other courier key works). |
| Q4' | Courier ran the authentication | `ServerAccept(..) ==> CourierAccept(pkA,pkB,o,p,SID,rB) || CorruptB(pkB)` | **true** | An honest assigned courier accepted the recipient's response in that session. |
| Q4b | Dishonest assigned courier | `ServerAccept(..) && CorruptB(pkB) ==> RecipientSignedStmt(same)` | **true** | Even the assigned courier, if dishonest, cannot fabricate or alter a record (e.g. change `t_i`) without the honest recipient's statement signature. |
| Q6 | Upload replay (informative) | `inj ServerAccept ==> inj CourierSealed || CorruptB` | **false** (expected) | Cryptographic checks alone accept a re-submitted upload; duplicates are stopped by the EID key and package uniqueness in the database (not modelled). Non-injective version is true. |
| Q5 | Key secrecy | `attacker(sk_S)`, `attacker(sk_A)`, `attacker(sk_B)` | **true** (not derivable), 3/3 | Sanity. |

### Variant `handover_leaked_ska.pv` (honest recipient key may be stolen)

| # | Query | Result | Meaning |
|---|---|---|---|
| L1 | Q1 without a leak disjunct | **false** (expected) | With a stolen `sk_A` the attacker passes the courier's authentication: the protocol authenticates the key, not the person. |
| L2 | Q3 without a leak disjunct | **false** (expected) | With a stolen `sk_A`, the server accepts a record the genuine recipient never signed (the trace found uses a dishonest assigned courier who signs both halves). |
| L3 | Q1 `|| LeakA(pkA)` | true | Key theft is the only way to break Q1 in the model. |
| L4 | Q3 `|| LeakA(pkA)` | true | Likewise for Q3. |
| L5 | Q4 (courier accountability) | true | A stolen `sk_A` does not let anyone but the assigned courier get a record accepted. |

### Mutation tests (model is not vacuous)

| File | Change | Query | Result |
|---|---|---|---|
| `handover_no_sid.pv` | SID removed from `m` | N1: Q1 (agreement incl. SID) | **false**: attacker swaps the SID in M2; the recipient signs, the courier accepts a response not bound to its SID. |
| | | N2: injective agreement on everything except SID | true (the fresh `r_B` still prevents replay) |
| | | N3: Q3 at the server | true (the DSHR statement and `h_auth` still bind the SID, so the record is still session-bound) |
| `handover_no_nonce.pv` | `r_B` and SID removed from `m` | R1: non-injective agreement on (pkA, pkB, order, pkg) | true |
| | | R2: injective version | **false**: replay attack found: one recipient response accepted in two courier sessions (trace in `results/handover_no_nonce.txt`). |
| | | R3: Q1 (agreement incl. SID, `r_B`) | **false** |
| | | R4: Q3 at the server | true: a replayed response passes AOAP but cannot become an accepted record, because the recipient never signed a statement for the new session. |

So the model detects the expected replay when the freshness inputs are removed. N3 and
R4 also show that, in this model, the DSHR statement provides session binding of the
record independently of the challenge digest.

## Code facts the model follows (differences from the short protocol summary)

- The statement is `{v, order_id, package_id, sid, h_auth, t_i, pk_a, pk_b, meaning}`;
  it also contains `pk_A`, `pk_B`, a version and a fixed meaning string (the paper's
  Eq. (statement) includes `pk_A`, `pk_B`; the meaning string and version are omitted
  there).
- `h_auth` hashes `H(oac bytes)`, the **whole** challenge (including `v`, `t_challenge`,
  `policy_req`), `sigma_A`, `sigma_UV` and the level.
- All signatures sign `TAG || 0x00 || payload`; `sigma_DA` and `sigma_DB` use the same
  tag `DSHR-v1` over the same `D`. The recipient uses one key `sk_A` for both `AUTH-v1`
  and `DSHR-v1`; the tags separate the two uses.
- M5 carries `(sid, d = D, sigma_DA)`; the courier rebuilds `D` from his own record and
  requires equality.
- M4 (level, `t_i`, decision) is unauthenticated. The recipient puts the received level
  into her `h_auth`; a mismatch only makes the record incomplete.
- The recipient does not check challenge freshness or SID reuse; she signs any challenge
  that matches one of her OACs (order, package, `pk_B`).
- The server checks the courier against its **assignment table**, not against the signed
  assignment (the upload does not carry the assignment), and requires the uploaded OAC to
  be byte-identical to the issued copy.
- The server does not check SID or `r_B` freshness; duplicates are handled by
  `EID = H(EVENT, order, pkg, SID, pk_B)` as a primary key and by `UNIQUE(package_id)`.
- The upload "channel" is a seal: `courier_pk` is read from the claimed bundle, must be
  an ACTIVE registered courier, and the `UPLOAD-v1` signature must verify under it.
- The courier's recipient-key and policy-binding checks are system flags; the PROPOSED
  profile enables both (`baselines/proposed.py`), and the model includes the
  recipient-key check (policy binding is abstracted).
