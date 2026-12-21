# D5 — R24C Single-RTT Integrity Equivalence Analysis

## Protocol Summary

- **2-RTT Reference (`r23j9_crystal` / `r24b_unified`):**
  1. Sender sends `begin(label)`.
  2. Receiver generates fresh 192-bit per-trial challenge `nonce = secrets.token_hex(24)` and replies `challenge(nonce)`.
  3. Sender replies with Ed25519-signed `lease(nonce, cp, rroot, dm, enrollment, ticket, label, ttl)`.
  4. Receiver verifies signature + `nonce`, consumes replay-ledger entry, and commits FOEDUS archive entry (`r23j9_crystal` uses two separate durability barriers; `r24b_unified` uses one atomic SQLite WAL `PRAGMA synchronous=FULL` transaction).

- **1-RTT Unified (`r24c_1rtt_unified`):**
  1. At session handshake, receiver establishes a fresh session-scoped `session_salt` (bound to the live SSH session + host `boot_id`).
  2. For each trial, sender sends ONE Ed25519-signed `lease_1rtt(session_salt, counter, sender_nonce, boot_id, stage, epoch, payload, ttl)`.
  3. Receiver verifies signature, exact `session_salt`, exact `boot_id`, strictly monotonic `counter > last_counter`, unseen 192-bit `sender_nonce`, admissible `stage`, non-withdrawn `epoch`, and deadline `now < deadline`, then commits BOTH the replay ledger (`replay_nonces` / `last_counter`) and the SHA-256 hash-chained `unified_archive` row in **one** atomic SQLite WAL `PRAGMA synchronous=FULL` transaction.

## Formally Proved Equivalence (`coq/R24C_Equiv.v`, Coq 8.20.1 `coqchk -silent`, 0 axioms)

1. `r24c_no_replay_equivalence` & `r24c_no_delayed_replay`: Any accepted 1-RTT frame is unconditionally rejected on immediate or arbitrarily delayed replay, equivalent to 2-RTT per-trial challenge consumption.
2. `r24c_cross_session_and_reboot_refused`: Any frame signed for `(session_salt_1, boot_id_1)` is rejected under `(session_salt_2, boot_id_2)`.
3. `r24c_withdrawal_monotonicity`: Once withdrawn at epoch `ew`, no pre-withdrawal frame (`epoch <= ew`) or non-admissible stage (`Withdraw`, `Restore`, `Stale`, `Missing`) is accepted in either 1-RTT or 2-RTT.
4. `r24c_atomic_commit_no_split_brain`: Because replay-ledger consumption and `unified_archive` append share one SQLite WAL `synchronous=FULL` transaction, `length(seen_nonces) == length(archive)` is an inductive invariant across all accepts, rollbacks, and crashes before commit — strictly **stronger** than 2-RTT's two-barrier `r23j9_crystal` path, which has an inter-barrier crash window.

## Honest Threat-Model Nuance (Per-Session vs Per-Trial Server Freshness)

There is one genuine cryptographic difference between 2-RTT and 1-RTT that must be stated explicitly:

- **2-RTT provides per-trial server-chosen challenge freshness:** the sender cannot even begin signing trial `k` until the receiver emits trial `k`'s random challenge, proving that the sender signed trial `k` *after* the receiver's trial-`k` message.
- **1-RTT provides per-session server-chosen challenge freshness:** the receiver's random `session_salt` proves that every signed frame was produced *after* the current session handshake (preventing all offline pre-computation across sessions or reboots). Within a single live session, a compromised sender that holds the signing key *could* pre-sign future monotonic counter values `k+1, k+2, ...` for the current `session_salt` before the receiver requests them; however:
  - It still cannot replay any already-consumed `(counter, nonce)`,
  - It cannot cross a session boundary (`session_salt` changes) or reboot (`boot_id` changes),
  - It cannot bypass a withdrawal (`epoch` / stage gate), and
  - Every frame is bounded by the receiver's monotonic deadline window (`ttl = 5s`) and Ed25519 signature verification.

For ARDA × BEAST Crystal Compute's single-operator Valinor↔Acer authenticated channel, per-session server challenge freshness + monotonic counter + 192-bit sender nonce + 5s expiry + Ed25519 + atomic single-WAL commit preserves all replay, cross-reboot, withdrawal, and crash-atomicity guarantees while eliminating 1 full network RTT.
