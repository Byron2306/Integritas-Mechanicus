# ARDA gen16 — k-of-n remote witness quorum for verdicts (design)

Branch: foedus-gen16-quorum (off foedus-gen15-deployment @ 9de5045). Status: **design + offline code only.**
Nothing here was deployed, signed, called or spent: no CF leaf, no Rekor entry, no HF push, no wrangler, no gh
variables/secrets, no writes to /etc/arda, /var/lib/arda or /usr/lib/arda.

## 1. Problem

Today a verdict (boot grade, admission, release) has at most one remote vote: the Acer verifier (port 8766). Its
signed request_digest covers only manifest_id/digest, attestation_timestamp, ok, production_ready and failures
(gen15/gradefix/PLAN.md, gap 5). PCRs, the quote, chain_hash, boot measurement and software binding sit in the unsigned
gate wrapper, the Acer trusts the attester's own tpm2_checkquote, and the nonce is local
(require_verifier_nonce=False). The cloud_witness hook (attestation/cloud_witness.py) is a mock (is_mock=True).
The CF worker, HF Space and arda-pq-witnesses sign admissions and permits, not per-boot verdicts.

Gen16 goal: a verdict counts only if k of n independent witnesses each re-check the evidence themselves and
sign a vote bound to one expanded request digest, one round nonce and one quorum policy.

## 2. Threat model

Assets: the green/red verdict the grader emits, and the admission/release decisions gated on it.

| # | Adversary / fault | In scope? | Defence |
|---|---|---|---|
| T1 | Compromised Lenovo userland (root after boot) forging a green verdict | yes | the Lenovo never votes; witnesses verify the TPM quote against a pinned AK and their own baseline |
| T2 | Tampered unsigned evidence (PCRs, chain_hash in the gate wrapper) | yes | everything a check reads is inside the gen16 request and covered by request_digest |
| T3 | Replay of an old green vote or quote | yes | per-round grader nonce in the quote's qualifyingData and in every vote; vote TTL; replay cache |
| T4 | One witness compromised or buggy (signs anything) | yes | k ≥ 2 from distinct failure domains; one witness can never make green alone |
| T5 | One witness offline / slow (HF cold start, Acer asleep, GH queue) | yes | k < n; routine tier tolerates one missing witness |
| T6 | Witness equivocation (two different votes in one round) | yes | grader detects, discards that witness for the round, reports it; admission tier anchors the certificate in Rekor |
| T7 | Split view (different certificates shown to different parties) | admission tier | Rekor inclusion of the quorum certificate hash |
| T8 | Byron's GitHub account compromised | partial | correlated domain: GH workflow + CF burn markers + repo code. Policy caps GitHub-dependent witnesses at one counted vote per domain |
| T9 | Physical TPM attack / malicious firmware below PCR 0 | no | out of scope (same as gen15) |
| T10 | Byron (sole operator) acting maliciously | no | all witnesses share one operator; quorum defends against compromise, not against the owner |
| T11 | Downgrade to gen15 single-vote grading | yes | grader requires schema arda.verdict_request.v16 + policy sha pinned in the host policy; v15 votes are rejected |

## 3. Witnesses and their independence

| id | Witness | Signature | Infra / failure domain | What it can check independently | Independence notes |
|---|---|---|---|---|---|
| acer | Acer verifier :8766 (tailnet) | existing verifier key (Ed25519 assumed in the reference code; pin the real key_id) | Byron's LAN/tailnet, separate hardware | full: tpm2_checkquote with pinned AK pub, its own baseline, EK chain, event-log replay, nonce | different machine and OS image; same owner and tailnet. Hardening step 1 in gradefix (own checkquote/baseline/nonce) is a precondition for counting it in gen16 |
| hf | HF Space byron230686/arda-pq-policy-witness | SLH-DSA-SHA2-192s (stateless) | Hugging Face infra, HF account Byron230686 | quote signature (pure-software TPMS_ATTEST parse + AK verify), PCR digest recomputation, baseline compare from the Space's pinned files, policy/enrollment hashes, nonce | different cloud and identity provider from GitHub. Stateless PQ signature, so votes cost nothing but compute. Space may sleep → cold start |
| gh | GitHub Byron2306/arda-pq-witnesses workflow, environment arda-quorum-vote | existing witness key in the environment (or Sigstore keyless; see §9) | GitHub Actions runners | same software checks as hf, from the repo's pinned baseline; for the admission tier the environment's required-reviewer rule adds a human gate | shares the GitHub domain with CF burn markers and with the source of every witness's code |
| cf | Cloudflare HSS Worker (epoch 2, expires 13 Jan 2027) | HSS/LMS H10 (stateful, 1024 leaves) | Cloudflare | the same software checks in JS; plus the GuardedHssSigner burn-before-sign | strongest key custody (key never leaves the Worker state). **Every vote spends a leaf**, so admission tier only |
| rekor | Rekor public transparency log | — (log, not a voter) | Sigstore/Linux Foundation | none of the evidence; records that a certificate existed at a time | gives T6/T7 protection; never counts toward k |

Failure domains used by the policy: acer=lan, hf=huggingface, gh=github, cf=cloudflare. cf's burn marker depends on
GitHub, so for availability cf is partially correlated with gh; for forgery it is not (the HSS key is only in CF).

## 4. Recommended quorum

Two tiers, one policy file each (schema arda.quorum.policy.v1).

**Routine tier (every boot grade / timer regrade): 2-of-3 over {acer, hf, gh}, at least 2 distinct failure domains,
any valid reject vetoes.**
* Why 2: one compromised or buggy witness (T4) can't make green; one offline witness (T5) doesn't block.
* Why not cf: at 1–3 grades/day the 1015 free leaves last 1–3 years and the key expires monthly-renewed; leaves are the
  scarce resource (see the cost table). Stateless or no-signature-budget witnesses only.
* Why not 3-of-3: the HF Space sleeps and the Acer is a laptop; unanimity turns ordinary outages into red boots.
* Veto: a correctly signed reject from any enrolled witness makes the outcome "contested" (not green). A compromised
  witness can then only cause a denial of service, which is the safe direction for this system.

**Admission / release tier (generation admission, release authority): 3-of-4 over {acer, hf, gh, cf}, acer required,
3 distinct failure domains, any valid reject vetoes, the quorum certificate must be anchored in Rekor before activation.**
* acer required because it is the only witness that can replay the full event log against the hardware baseline today.
* cf counted here because it is the best-custodied key and admissions are rare (1 leaf each, plus ≤1 retry).
* gh's vote in this tier must come from a job gated by the environment's required reviewer (Byron) → human-in-the-loop.

If acer is unavailable for an admission, the answer is wait, not lower k.

## 5. Binding: the expanded gen16 request digest

Schema arda.verdict_request.v16 (canonical JSON: UTF-8, sorted keys, separators "," ":", no floats, no NaN).
Fields (all hex sha256 lowercase unless noted):

    generation: 16
    host: { ek_pub_sha256, ak_pub_sha256, ak_pub_b64 (TPM2B_PUBLIC) }
    round: { round_id, nonce (64 hex, grader random), issued_at, expires_at }   # RFC3339 UTC "Z"
    manifest: { manifest_id, manifest_digest }
    attestation_timestamp
    quote: { attest_b64 (TPMS_ATTEST), signature_b64, sig_alg, qualifying_data }
    pcrs: { bank: "sha256", values: { "0","1","4","7","8","9","11": hex } , pcr_digest }
    event_log_sha256, chain_hash, boot_measurement
    software_binding: { release_id, boot_deployment_fields_sha256 }
    ek_chain: { result: "verified"|"failed"|"absent", ek_cert_sha256 }
    local_verdict: { ok, production_ready, failures: [str] }   # the attester's own opinion; witnesses do not trust it
    policy: { baseline_sha256, enrollment_sha256, quorum_policy_sha256, tier: "routine"|"admission" }

    request_digest = sha256( b"ARDA-GEN16-VERDICT-REQUEST\x00" || canonical(request) )
    quote.qualifying_data MUST = sha256( b"ARDA-GEN16-QUOTE\x00" || bytes.fromhex(round.nonce) )

The gen15 digest fields (manifest, timestamp, ok, production_ready, failures) are a subset, so gen15's request is
recoverable from a v16 request; the reverse is not, which is what stops downgrade (T11).

Each vote signs ARDA-GEN16-QUORUM-VOTE\x00 || canonical(vote without "signature") and carries request_digest,
round_id, nonce and quorum_policy_sha256. The grader recomputes request_digest from the request it holds and counts a
vote only if all four match. Schema: schema/arda.quorum.vote.v1.schema.json.

## 6. What each witness checks (a vote is "approve" only if all pass)

1. schema/generation = v16/16; canonical form round-trips; request_digest recomputes.
2. round: now within [issued_at − skew, expires_at]; round TTL ≤ 15 min; nonce is 32 bytes; this witness has not
   voted on this (round_id, nonce) before (witness-side replay cache).
3. quote: TPMS_ATTEST magic/type = quote; signature verifies with ak_pub; sha256(ak_pub) = host.ak_pub_sha256 and
   equals the witness's pinned AK for this host; qualifyingData = H(nonce); PCR selection ⊇ {0,1,4,7,8,9,11};
   pcrDigest = sha256(concat selected PCR values) = pcrs.pcr_digest.
4. baseline: PCR values equal the witness's OWN pinned baseline (baseline_sha256 must also equal its pinned hash);
   PCR 11 per the gen16 PCR11 option C rule once written (until then: exact match to the pinned set).
5. software binding: boot_deployment_fields_sha256 and release_id match the witness's pinned release record.
6. enrollment/policy: enrollment_sha256 and quorum_policy_sha256 match pinned values and the witness's key is inside
   the policy window (CF epoch 2 ends 13 Jan 2027).
7. acer only: event-log replay = PCRs; EK chain to the vendor root; checkquote with tpm2-tools.
8. cf only: leaf budget (§8) allows a vote for this tier; never leaves ≤ 8.

"reject" = a check failed (list which). "abstain" = the witness can't decide (e.g. missing pinned baseline); it never
counts and never vetoes.

## 7. Freshness and replay rules (grader side)

* The grader creates the round (nonce from os.urandom(32)), TTL 900 s, max clock skew 120 s.
* Vote valid only if issued_at ∈ [round.issued_at − skew, round.expires_at + skew], expires_at − issued_at ≤ 900 s,
  and now ≤ vote.expires_at + skew at grading time.
* Replay cache: (witness_id, round_id) and vote sha256, kept under the grader's state dir for 30 days; a second,
  different vote from the same witness in the same round = equivocation → all of that witness's votes in the round
  are discarded and reported.
* Each witness counts at most once; votes from unknown witnesses, wrong key_id, wrong scheme, expired witness keys or
  a policy mismatch are invalid (reported, never counted, never veto).
* The certificate (arda.quorum.certificate.v1) lists the counted vote hashes so it can be anchored in Rekor.

## 8. Failure modes

| Failure | Effect | Handling |
|---|---|---|
| one witness offline | routine: still green with the other two; admission: wait | grader reports "insufficient" if < k; retry new round |
| HF Space cold start (free tier sleeps) | vote late | client timeout 120 s, one retry, new round only if TTL passed |
| GH queue / reviewer not present | admission vote waits | admission tier expects minutes–hours; round TTL for admission may be raised to 24 h by policy |
| Acer asleep/off tailnet | routine still green via hf+gh | admission blocked (acer required) |
| clock skew | votes invalid | 120 s skew; witnesses use NTP-synced platform clocks |
| CF key expiry (13 Jan 2027) / enrollment expiry | cf votes invalid | renew 1 leaf/epoch, before expiry |
| CF leaf exhaustion / key quarantined | cf can't vote | budget guard; rotation at < 128 leaves left |
| equivocating witness | that witness ignored in the round | reported; manual review; key revocation via policy update |
| request digest mismatch | vote invalid | usually a client bug or tampering; red if quorum can't be met |
| Rekor outage | admission can't activate | wait; never skip the anchor for admission |
| all witnesses share a bug | wrong green | code diversity: acer uses tpm2-tools, hf/gh Python, cf JS |
| GitHub account compromise | gh vote forged + CF burn markers | gh counts once; routine still needs acer or hf; admission needs acer + cf/hf |

## 9. Rollout (all steps need Byron's go; none done)

1. Merge this design + grader module behind a policy flag (grader default unchanged: gen15 single vote).
2. Acer hardening (gradefix step 1) — needs Acer access.
3. HF Space: add the reference route; push to the Space (HF push).
4. GitHub: add the reference workflow + environment arda-quorum-vote with required reviewer (repo/env changes).
5. CF: add quorum-vote route to the worker (wrangler deploy); first real vote spends leaf ≥ 9 only after gen15 admission used 8.
6. Write the two policy files, pin their sha in the host policy (root, /etc/arda — Byron).
7. Shadow mode: grader computes the quorum outcome next to the gen15 result for ≥ 7 days, then enforce.

See COST.md for cost and the CF leaf budget.


## 10. Notes from the reference implementation

* host.ak_pub_b64 (TPM2B_PUBLIC) is carried as host.ak_pub_pem (SubjectPublicKeyInfo PEM from tpm2_readpublic -f pem,
  pinned by every witness at enrollment); ak_pub_sha256 = sha256 of that PEM text. Quote signatures are accepted as DER
  or raw r||s (P-256) and RSASSA-SHA256.
* Canonical JSON must sort keys by Unicode code point (Python's order). The CF reference does this explicitly; a test
  checks Python/JS digest parity on non-BMP and U+2028 keys/values.
* cf never signs a reject: a failed check returns an unsigned refusal and spends no leaf. Its "no vote" already blocks
  admission green (acer required, 3-of-4). acer/hf/gh do sign rejects, which veto.
* A vote with decision approve and any failed check is invalid (not counted, not a veto).
* Policies are validated before grading: 2 ≤ k ≤ n, required ≤ k, key_id = sha256(public key), min domains reachable.
* SLH-DSA and HSS verifiers are injected into grade_quorum(); without them those votes are invalid
  (scheme_unavailable) — never silently accepted.
* arda-pq-witnesses (public) already has environments arda-gen14-permit-authority, arda-pq-enrollment, arda-pq-review,
  arda-rekor-signing, arda-release-authority, arda-release-authority-enrollment; the draft uses two new ones
  (arda-quorum-routine, arda-quorum-admission) so quorum keys are not shared with permit/release keys.
