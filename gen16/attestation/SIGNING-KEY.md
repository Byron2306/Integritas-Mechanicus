# gen16 — which key should sign the Acer's verdicts about the Lenovo?

Question (piece 3): keep the key the Acer signs Lenovo verdicts with today, `arda-lenovo-r13-20261015`
(public key file sha256 `f962e15b…`), or move to `arda-acer-r15-20261016` (public key sha `bde70518…`)?

## What is live today (read-only check on the Lenovo, 20 Dec 2026)

* `/var/lib/arda/verifier/latest-verdict.json` → `signed_verdict.verification_material.key_id` =
  `arda-lenovo-r13-20261015`. The Acer (100.100.171.61:8766) signs every Lenovo post-boot verdict with it.
* The Lenovo pins that public key in `/etc/arda/verifier/verifier-key.pub.pem` and
  `/var/lib/arda/verifier/lenovo-r13-verifier-public.pem` (both file sha256 `f962e15b9bb71b1d…`), and
  `/etc/arda/attested-host.env` sets `ARDA_VERIFIER_KEY_ID=arda-lenovo-r13-20261015`.
* `arda-acer-r15-20261016` is the key of the Lenovo's own `:8094` service, which is the reciprocal verifier
  *for the Acer* (gen15/gradefix/PLAN.md, "Corrections"). The names follow the *subject* being verified, not the
  signer host: r13 = "verdict about the Lenovo", r15 = "verdict about the Acer".

## Recommendation: keep `arda-lenovo-r13-20261015` (f962e15b) for gen16

1. **It is already the pinned trust anchor on the Lenovo.** Moving the Acer to r15 would mean re-pinning on the
   Lenovo (`/etc/arda/verifier`, attested-host.env, grader key id) in the same window as the measured-code change,
   which adds a second trust change to an admission that is already gated.
2. **r15 belongs to the other direction.** Using the Lenovo's Acer-verifier key to sign Lenovo verdicts would blur
   which key vouches for which host, and a compromise or rotation of one role would hit the other.
3. **Nothing in gen16 needs a new key.** Pieces 2–5 change *what* is signed (request_digest v2, evidence summary,
   verifier-issued nonce, AK credential result), not *who* signs. The v2 payload carries `key_id`, so the grader's
   `verify_signed_verdict()` keeps working with the existing pin.
4. Key ids in the test fixtures and the `verifier_session.py` config example that say `arda-acer-r15-20261016`
   are placeholders for a verifier id; the Acer config written by `rollout/g16-31-acer-verifier-config.sh` uses
   `verifier_id: arda-acer-gen16-verifier` and does not touch `ARDA_VERIFIER_KEY_ID`.

If Byron later wants a dedicated gen16 key, do it as its own gated rotation: generate on the Acer, pin the new
public key on the Lenovo next to r13, accept both during an overlap, then retire r13. Not part of this branch.
