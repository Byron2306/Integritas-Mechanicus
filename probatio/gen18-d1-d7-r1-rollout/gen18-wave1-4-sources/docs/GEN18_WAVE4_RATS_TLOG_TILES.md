# ARDA GEN18 Wave 4 — IETF RATS/EAT & C2SP `tlog-tiles` Portable Proof Exporters (P7)

## Overview

Wave 4 (`feat/gen18-wave4-rats-tlog-export`, PR #19) adds pure-stdlib, offline-verifiable standards exporters and a zero-ARDA-import clean-room verifier over sealed AETERNITAS evidence archives and ARDA attestation snapshots:

1. **IETF RATS / RFC 9711 EAT Exporter (`gen18/portable-proofs/arda_rats_eat_export.py`):** Converts an ARDA operational/soak snapshot into a canonical `arda.rats.eat.v1` JSON claims bundle (`ueid`, `hwmodel`, `swname`, `swversion`, `measres`, `bootseed`, `boot_id`, `active_generation`, `iat`, `exp`, and `submods` for `tpm_pcr11`, `quorum_state` with Amendment #3 freshness/`boot_id`/`active_generation`, `aeternitas_archive`, and `bpf_lsm_topology`) with deterministic canonical `claims_sha256` commitment.
2. **C2SP `tlog-tiles` Static Merkle Tile Exporter (`gen18/portable-proofs/arda_tlog_tiles_export.py`):** Reads sealed AETERNITAS segments (`segment-NNNNNN.jsonl` + `segment-NNNNNN.seal.json`), computes an RFC 6962 SHA-256 Merkle tree (`0x00 || leaf`, `0x01 || left || right`), emits static `tile/0/<N>[.p/<W>]`, `tile/entries/<N>[.p/<W>]`, and C2SP `checkpoint` (`<origin>\n<tree_size>\n<base64_root_hash>\n`), and generates RFC 6962 inclusion & consistency proofs.
3. **Zero-ARDA-Import Clean-Room Verifier (`gen18/portable-proofs/verify_portable_proofs.py`):** Imports ONLY Python 3 stdlib (verified via AST test). Independently validates `arda.rats.eat.v1` bundles, C2SP `tlog-tiles` directories, inclusion proofs, and consistency proofs, rejecting any single-byte tamper.

## Clean-Room Verification Commands

```bash
python3 gen18/portable-proofs/arda_rats_eat_export.py --snapshot <snap.json> --out <eat.json> --iat <epoch>
python3 gen18/portable-proofs/verify_portable_proofs.py verify-eat --eat <eat.json> --now <epoch> --expected-boot-id <uuid> --expected-generation 16
python3 gen18/portable-proofs/arda_tlog_tiles_export.py --archive-dir <archive> --out-dir <tiles>
python3 gen18/portable-proofs/verify_portable_proofs.py verify-tiles --tiles-dir <tiles>
```

## Post-Soak Publication Checklist

- **Do NOT publish or touch live host state until the AETERNITAS-specific 72-hour soak clears: approximately Wednesday, 23 December 2026 at 15:59 SAST or later** (72 hours after the 20 Dec 2026 15:59 SAST AETERNITAS-FOEDUS rollout).
- Export static `tlog-tiles` + `arda.rats.eat.v1` from the sealed post-soak archive and verify offline with `verify_portable_proofs.py` before any external witness cosigning.
