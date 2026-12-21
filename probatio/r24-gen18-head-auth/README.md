# PROBATIO-R24 Track B — ARDA Gen18 Authenticated Quorum Head & Cross-Reboot Withdrawal (offline qualification)

## Scope flags

- `execution_authority: "NONE"`
- `production_changes: false`
- `hardware_attestation: false`
- `bpf_enforcement: "UNKNOWN"`
- `live_spend: 0`, `host_mutations: 0`, `ephemeral_offline_keys_only: true`

This is an **offline simulation**. It reads no live ARDA state, no live witness keys, no
`/sys/fs/bpf` maps, and changes nothing on the host. It does not deploy Gen18. Live Gen18
rollout remains gated on the AETERNITAS 72-hour soak (Wed 23 Dec 2026 ~16:00 SAST).

## Seals

| Artifact | SHA-256 |
|---|---|
| `PROBATIO-R24-QUAL` evidence root (`SHA256SUMS`) | `0cd56ab2c7d4c27efaf33c2d89e76319977f1419969eeaf8aa174ea84e4a8857` |
| `coq/HeadAuth.v` | `84946dc74d3f174cc82a90df8b2c42ad4656e878404e534835ce5c2e711cd101` |
| `abi_quorum_v1.c` | `6ec44aaef2c80a8c2f6b500bfe71e3a48aa515253afae3b319e1068504aeba1e` |
| `gen18_crystal_qual.py` | `07c93aedb620eed162248abbd4d69a902d65a17d7c2c94d6e80a2cde037e444d` |
| `TRACK_B_REPORT.json` | `2e334587b6cf71def970c925015726eb47f46af773c5616cce480199c0444507` |
| `arda_rats_eat_r24.json` | `888711e38dc680155a14c3e91ef91ee935252ab38f0ca8c44eb38b55bb995c0e` |
| `c2sp_checkpoint.txt` | `225e3258d0bdb5a395df808da239783d739e637d51dd45d23236ec217fc90c71` |
| compiled `libarda_gen18_abi.so` (not committed) | `4027829f050f76dd98db23fbf4c2f5683bd96c5dca50df1a1868f09ce1824577` |

`QUAL_SHA256SUMS` is the manifest of the whole qualification root (Tracks A, B, C). Its own
SHA-256 is the qualification seal above. Compiled `.vo`/`.so` objects and the rootless Coq
toolchain are listed in it but are **not** committed here.

## Coq / coqchk

`coq/HeadAuth.v` (Coq 8.20.1) builds on the R23G modules `Reach`, `Propagate`, `Binding`,
`Continuity`, `Identity`, `Fundamentum` and `Admit` (from `PROBATIO-R23G`, sealed
`c3240d3a2f81c14b12e26f1dcfd3579b3b5e30174cd0f33c5f1f90bc1cbfba3b`). Those ancestor modules are
not duplicated in this directory.

Four theorems are `Closed under the global context` (0 axioms), and `coqchk -silent` accepted
`HeadAuth` together with the full closure
(`World Identity Concrete Fundamentum Admit Transfer NativeRefine HeadAuth`, `COQCHK_R24_ALL_8_CLOSED_PASS`):

- `HeadAuth.cross_reboot_snapshot_refused`: a ticket bound to an old boot ID is refused when the host boot ID differs.
- `HeadAuth.cross_reboot_withdrawal_refused`: on a scoped sample, `Withdraw`, `Restore`, `Stale` and `Missing` stages are refused.
- `HeadAuth.degraded_or_stale_head_refused`: fewer than 2 domains, stale vote age, expired boottime, SERAPH expansion flag false, custody flag false, or non-zero audit loss all refuse.
- `HeadAuth.gen18_admit_implies_safe_byte`: a Gen18-permitted ticket that passes `Admit.test` and is in `Admit.selected` yields `Admit.safe_byte`.

Honest boundary: `gen18_head` is an abstract record of the Gen18 Wave 2 conditions. The proof
does not model Ed25519 signatures, the kernel BPF map, or the live writer; those are exercised
only by the test harness below.

## 56-byte Wave 2 ABI (`abi_quorum_v1.c`)

`struct arda_quorum_state_v1` laid out as `<5Q4I` (56 bytes), matching
`docs/GEN18_WAVE2_QUORUM_STATE_MAP.md` on the Gen18 branches:

| Offset | Field |
|---:|---|
| 0 | `updated_boottime_ns` |
| 8 | `expires_boottime_ns` |
| 16 | `active_generation` |
| 24 | `boot_id_lo` |
| 32 | `boot_id_hi` |
| 40 | `abi_version` (1) |
| 44 | `quorum_ok` |
| 48 | `approvals_count` |
| 52 | `max_vote_age_s` |

`_Static_assert(sizeof(...) == 56)` and `_Static_assert` that bit 18
(`FOEDUS_EFFECT_NET_EGRESS_MODEL`) does not collide with `FOEDUS_ABSOLUTE_DENY_MASK` (`0x2f800`).
`verify_quorum_state_bytes` rejects wrong length, ABI version, `quorum_ok != 1`, fewer than 2
approvals, generation 0 or mismatch, boot-ID mismatch, and expired or future-updated timestamps.

## Harness: 14/14 ephemeral Ed25519 cases (`gen18_crystal_qual.py`)

Two ephemeral in-memory Ed25519 witness keys (`lan-acer` and `cloud-hf` domains) sign
`ARDA-GEN16-QUORUM-VOTE` canonical votes. Synthetic boot IDs
`11111111-2222-4333-8444-555555555555` (boot A) and `aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee` (boot B),
generation 18. Result: **14/14 passed** (2 admitted, 12 refused).

| Case | Result |
|---|---|
| 01 valid boot A Seed | ADMIT |
| 02 boot A pre-withdrawal snapshot replayed against boot B head | refused (`cross_reboot_boot_id_mismatch`) |
| 03 boot B Withdrawal stage | refused (`crystal_stage_refused:Withdraw`) |
| 04 boot A quorum votes replayed on boot B | refused (`vote_boot_id_mismatch`) |
| 05 boot B fresh 2-of-2 Reissue | ADMIT |
| 06 single-domain quorum | refused (`insufficient_domains`) |
| 07 vote age 350 s > 300 s | refused (`stale_vote_age`) |
| 08 now past `expires_boottime_ns` | refused (`abi_reject_-3`) |
| 09 signed reject vote | refused (`contested_veto`) |
| 10a credential path under `.cache/huggingface/token` | refused (custody) |
| 10b credential file mode 0644 | refused (custody) |
| 11a SERAPH request overlapping deny mask | refused |
| 11b SERAPH request with extra capability bit | refused |
| 12 audit loss count 1 | refused |

Honest boundary: the "CUSTODIA CREDENTIALIUM", "SERAPH non-expansion" and "NT-03" checks are
harness-level models of those rules (path/mode checks, mask checks, loss accounting on supplied
counters). They do not call the live ARDA implementations, and a real reboot is simulated by
changing the synthetic boot ID.

## Wave 4 portable outputs

- `arda_rats_eat_r24.json`: `arda.rats.eat.v1` claims bundle, `claims_sha256 = 240e732f85a98bee6bdb82e58f586112aaab2966fce4cdb2ebc80c1b81c2a6e2`.
- `c2sp_checkpoint.txt`: C2SP checkpoint over the 14 case records, RFC 6962 root `b4c7e090a8b50b800ac06dfd20f0843fc480ab2e9e9234feb3baba5dd33b703b`. Unsigned; no witness cosigning.

## Reproduce (ordinary user, offline)

```sh
gcc -O2 -Wall -Wextra -Werror -shared -fPIC -o libarda_gen18_abi.so abi_quorum_v1.c
# gen18_crystal_qual.py expects the library and outputs under
# /data/byron/PROBATIO-R24-QUAL/track_b; adjust TB if run elsewhere.
/usr/bin/python3 -IB gen18_crystal_qual.py   # needs python 'cryptography'
# Coq (with R23G .vo files on the load path):
coqc -q HeadAuth.v && coqchk -silent HeadAuth
```

Paired Track A (native refinement) and Track C (live Valinor-Acer benchmark) are in
`Byron2306/EdgeK-BEAST` under `probatio/r24/`.
