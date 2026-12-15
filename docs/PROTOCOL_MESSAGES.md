# Protocol messages

## Transport envelope (QR)
`env = cbor({"v":1, "t":<type>, "p":cbor(payload), "c":crc32(p)})` → text `"OD1+" + Base45(env)` (or `"OD1~" + Base64url`) → QR PNG (ECC M, box 4 px, border 4).
- If the text exceeds 1000 characters, it is split into frames `ODF:<msgid8>:<i>:<n>:<chunk>`, with at most 8 frames.
- The receiver decodes **pixels** with OpenCV, reassembles the frames, checks the msgid digest, CRC, version, type and the canonical encoding, and only then parses the payload.

| # | Type | Direction | Payload |
|---|---|---|---|
| M1 | `OAC` (B1: `TOKEN`) | Alice → Bob | `{oac: {b, s}}` |
| M2 | `CHALLENGE` | Bob → Alice | `{v, rb, sid, order_id, package_id, pk_b, t_challenge, policy_req ∈ {STANDARD, UV}}` |
| M3 | `RESPONSE` | Alice → Bob | `{sid, sig_a, sig_uv|null}` |
| M4 | `AUTH_RESULT` | Bob → Alice | `{sid, decision, reason, level, t_i|null}` |
| M5 | `HANDOVER_ACK` (PROPOSED) / `RECEIPT_ACK` (B3) | Alice → Bob | `{sid, d, sig_da}` / `{sid, sig_a}` |

These follow the message sequence of the article (Fig. 2). B1 sends M1 and M4 only, plus an unsigned courier receipt.

## OAC body (Eq. 1)
`{v, oac_id, order_id (ID_i), package_id (PKG_i), pk_a, pk_a_uv|null, pk_b, perm="RECEIVE_PACKAGE" (P_i), t_from, t_until (T_i), value_krw, device_class, fresh: {snapshot_id, seq, t_status} (F_i), policy: {policy_id, version, hash=SHA256(policy bytes)} (Π_i)}`

## Reconciliation upload (Bob → server after reconnect)
Sealed with `UPLOAD-v1` by Bob: `{system, courier_pk, oac, status, challenge, sig_a, sig_uv, level, record}`, where `record` is the DSHR `{t_i, stmt, sig_da, sig_db}`, the B3 receipt `{t_i, sig_a}`, or the basic receipt `{t_i, order_id, package_id, nonce}`.

## Status / reason codes
See `src/offline_delivery/constants.py`:
- `Decision` ∈ {AUTHORIZED, REJECTED, DEFERRED}
- `FareLevel` ∈ {STANDARD_AUTH, STEP_UP, DEFER}
- `HandoverState` ∈ {COMPLETE, HANDOVER_INCOMPLETE, …}
- `SarDecision` ∈ {ACCEPTED, ALREADY_PROCESSED, REJECTED, DISPUTED}
- About 60 `Reason` codes, for example `BAD_ISSUER_SIGNATURE`, `STATUS_TOO_OLD`, `STEP_UP_UNAVAILABLE`, `SESSION_MISMATCH`, `REVOKED_DURING_OUTAGE`, `CONFLICTING_FULFILLMENT`, `QR_PAYLOAD_TOO_LARGE`.

## Session state (Bob)
`sessions(sid, state ∈ {PENDING, CONSUMED, PROBED}, is_probe)` and `used_sids`.
- A response with a foreign SID gives `SESSION_MISMATCH` (or `SESSION_REPLAYED` if that SID was already consumed).
- A response older than 120 s gives `SESSION_EXPIRED`.
- Probe sessions are measurement-only and never authorize anything.
