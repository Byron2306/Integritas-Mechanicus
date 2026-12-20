# Pinned trust material for the clean-room verifier

| File | SHA-256 | Source / purpose |
|---|---|---|
| `arda-lenovo-r13-verifier-key.pub.pem` | `f962e15b9bb71b1d578d3828bbd9185c8434912c95897b8bd45857db5e5312f0` | Copy of `/etc/arda/verifier/verifier-key.pub.pem` (key id `arda-lenovo-r13-20261015`). The verifier pins the live file hash and requires the verdict's embedded key to equal it. |
| `microsoft-pluton-root-ca-2021.der` | `32ab5fe7cb4396659fcb621ca14c6fb8fc2420f64050637d77e45a86c5d3916e` | `/etc/arda/trust/microsoft-pluton/microsoft-pluton-root-ca-2021.pem` (DER content); identical to Microsoft's published `Microsoft Pluton Root CA 2021.crt`. The hash is of the DER certificate. |
| `sigstore-trusted-root.json` | `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66` | Sigstore public-good trusted root, fetched from the Sigstore TUF repository (`https://tuf-repo-cdn.sigstore.dev`). Equals the `trusted_root.json` target hash in TUF targets v14. Contains Fulcio CA chain, Rekor log keys (incl. `log2025-1.rekor.sigstore.dev`, Ed25519), CT log keys and TSA chain. |
| `sigstore-tuf-15.root.json` | see SHA256SUMS | TUF root v15 (expired 2026-11-20; used only as the previous root that signs v16). |
| `sigstore-tuf-16.root.json` | see SHA256SUMS | TUF root v16, expires 2027-04-22. |
| `sigstore-tuf-timestamp.json` | see SHA256SUMS | TUF timestamp referencing snapshot v166. |
| `sigstore-tuf-166.snapshot.json` | see SHA256SUMS | TUF snapshot referencing targets v14. |
| `sigstore-tuf-14.targets.json` | see SHA256SUMS | TUF targets listing `trusted_root.json`. |

The verifier checks the TUF chain offline: root v15 signs itself and v16 (threshold), v16 signs itself, timestamp,
snapshot and targets; timestamp -> snapshot version, snapshot -> targets version, targets -> trusted_root.json SHA-256.
Snapshot/timestamp expiry is not enforced because they are a point-in-time capture; the trusted root hash itself is pinned.

All files here are public keys, certificates or public metadata. No private key material.
