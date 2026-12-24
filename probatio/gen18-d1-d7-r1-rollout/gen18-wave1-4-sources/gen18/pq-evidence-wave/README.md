# ARDA GEN18.x Post-Quantum Evidence & Trust-Chain Wave (#1–#6, #8)

User-space hybrid post-quantum upgrades for ARDA Gen 18, built on **OpenSSL 3.5.7** native
`ML-DSA-65` (FIPS 204), `SLH-DSA-SHA2-192s` (FIPS 205), and `ML-KEM-768` (FIPS 203), using
detached JSON envelopes (`arda.pq.hybrid-envelope.v1`) rather than CMS/PKCS#7.

## Components
- `pq_hybrid_envelope.py` — Shared strict hybrid engine (Ed25519 + ML-DSA-65 / SLH-DSA-SHA2-192s, both required, domain-separated).
- `gen18_pq_evidence_adapters.py` (#1) — Hybrid signing/verification adapters for EAT/RATS, CUSTODIA receipts, FOEDUS permits, and portable proofs (plus optional `--pq-key` / `--require-hybrid-pq` flags in `arda_rats_eat_export.py` and clean-room `verify_portable_proofs.py`).
- `ringbuf_pq_checkpoint.py` (#2) — Hybrid-signed RFC 6962 STH checkpoints over Wave 1 AETERNITAS audit ringbuf archives (`segment-*.jsonl`).
- `quorum_pq_votes.py` (#3) — Hybrid Acer witness votes and detached hybrid signature over the 56-byte `quorum_state_v1.bin` payload prior to BPF map publish.
- `pq_attestation_envelope.py` (#4) — AK-bound ML-DSA-65 co-signature over `(tpm_quote || nonce || pcr_digest || boot_id)`; explicitly records `trust_boundary: "os_protected_software_key_bound_to_tpm_ak"` and `hardware_pq_claimed: false`.
- `slh_dsa_root_ceremony.py` (#5) — Strictly offline stateless hash-based `SLH-DSA-SHA2-192s` root tool for operational key cross-certification and generation promotion records.
- `transport/` (#6) — Staged opt-in OpenSSH 10.0p2 `mlkem768x25519-sha256` and nginx TLS 1.3 `X25519MLKEM768` configs + read-only probe script (explicitly noting Tailscale/WireGuard is classical Curve25519).
- `crypto_inventory.py` (#8 / §16) — Hybrid-signed cryptographic inventory honestly classifying every hardware-chain layer (UEFI/MOK/TPM/Linux 6.12/Rekor/Tailscale remain classical; Linux 7.0+ kernel PQ is out of scope for Gen 18).
- `arda_os/quantum_security.py` (#8) — Upgraded to real OpenSSL 3.5.7 ML-DSA + ML-KEM with fail-closed `PQUnavailableError` (silent SHA3/XOR simulation removed).
