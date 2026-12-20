# Gen17 admission-tier quorum qualification (Qualification #3)

Policy: `arda-gen16-quorum-admission-v2-acer0502` = admission v1 with Acer re-pinned from the stale
`a86aa33f` key to the live Acer verifier key `0502d659`. 3-of-4, Acer required, 3 distinct failure
domains, reject veto, Rekor anchor required before activation. Canonical policy sha256:
`67a812431fb745aaf0796240e4ff45793a8f163d55a1204849c78ac6e9467efe`.

Spend for the live 3-of-4 round (Acer + HF + GitHub approve, Cloudflare intentionally absent): **0 CF leaves,
0 Rekor entries**. The quorum certificate is graded green, but activation stays `blocked (anchor_required)`
until a verified Rekor anchor exists; anchoring is a separate, approved spend.

## Files
| File | Purpose |
|---|---|
| `policies/policy-admission-v2-acer0502.json` + `.sha256` | admission policy v2 |
| `pins/pins-admission-v2.json` | flat pins for Acer `pins-admission.json` and HF `overlay/providers/quorum/pins-admission.json` |
| `pins/github-quorum-pins-admission-v2.json` | wrapped pins for GitHub `quorum/pins/quorum-pins-admission.json` |
| `q-35-admission-quorum-drill.py` | `--verify-only` / `--dry-run` / `--prepare-request` / `--live` / `--drill` |
| `q-35-install-admission-v2.sh` | logged, snapshotted installer of policy v2 (with rollback stamp) |
| `tests/test_quorum_admission_failures.py` | offline admission failure matrix (23 tests, ported from 6d95601) |
| `tests/test_q35_admission_drill.py` | q-35 tests |

## Drill scenarios (run on the collected live votes, in memory)
D1 Acer+HF+GitHub, CF absent -> green (activation blocked: anchor_required); D2 drop Acer -> insufficient;
D3/D3b drop HF / GitHub -> insufficient (2 < k 3); D4 approve flipped to reject without re-signing -> invalid
bad_signature, no veto; D5 votes graded after expiry -> vote_expired; D6a corrupted signature -> bad_signature;
D6b graded under stale v1 policy / D6c Acer vote re-labelled a86aa33f -> key_id_mismatch; D7 forged conflicting
second vote -> bad_signature, ignored; D7b duplicate counts once; D8 Rekor anchor missing/wrong/unverified ->
activation blocked; D9 round_id replay -> round_mismatch.

Validly signed reject vetoes and validly signed equivocation need the witnesses' private keys, so they are
covered by the offline matrix (`reject_veto_from_*`, `equivocation_*`).
