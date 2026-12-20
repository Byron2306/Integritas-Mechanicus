# ARDA gen16 admission-tier quorum controlled failure matrix

- Generated: 2026-12-20T04:28:46Z (UTC)
- Policy: admission: 3-of-4, acer required, min_distinct_domains=3, require_rekor=true, reject_veto=true
- Keys: real ephemeral test keys (Ed25519 acer/github, SLH-DSA-SHA2-192s hf via OpenSSL, HSS/LMS H10 cf)
- Spend: 0 CF leaves, 0 Rekor entries, 0 workflow dispatches
- All expectations met: True

| Scenario | Grader outcome | Reasons | Invalid votes | Activation | Note |
|---|---|---|---|---|---|
| policy_shape | n/a | - | - |  | admission policy arda-gen16-quorum-admission-v1 canonical sha 7d8c499bfe5889123efd7babeb385dd7f8c7c1b69c303a073a6e3b46dd3af618; test policy re-keys every witness with ephemeral test keys (same schemes/domains/k/required flags), test policy sha be975b042efb37495e4a589fc2fa068feefab271b5c4eacc9b3400f197a63818 |
| real_test_key_signatures | n/a | - | - |  | Ed25519 (acer, github), SLH-DSA-SHA2-192s (hf, OpenSSL CLI) and HSS/LMS H10 (cf, native Cisco verifier) test signatures verify; a flipped signature byte is rejected for each scheme |
| happy_acer_hf_github | green | - | - | blocked (anchor_required) | grader green; activation blocked until a verified Rekor anchor exists |
| happy_acer_hf_cf | green | - | - | activate (-) |  |
| happy_acer_hf_github_cf | green | - | - | activate (-) |  |
| missing_required_acer_hf_github_cf | insufficient | missing_required:acer:debian-1 | - |  |  |
| acer_plus_only_hf | insufficient | approvals 2 < k 3 | - |  |  |
| acer_plus_only_github | insufficient | approvals 2 < k 3 | - |  |  |
| acer_plus_only_cf | insufficient | approvals 2 < k 3 | - |  |  |
| cf_outage_acer_hf_github | green | - | - |  | CF absent; remaining 3 satisfy 3-of-4 |
| cf_outage_acer_github_only | insufficient | approvals 2 < k 3 | - |  |  |
| acer_down_hf_github_cf | insufficient | missing_required:acer:debian-1 | - |  | fail-closed: admission waits for Acer, k is not lowered |
| acer_down_no_votes | insufficient | approvals 0 < k 3 | - |  |  |
| reject_veto_from_acer | contested | reject_veto:acer:debian-1 | - |  |  |
| reject_veto_from_hf | contested | reject_veto:hf:Byron230686.arda-pq-policy-witness | - |  |  |
| reject_veto_from_github | contested | reject_veto:github:Byron2306.arda-pq-witnesses.admission | - |  |  |
| reject_veto_from_cf | contested | reject_veto:cloudflare:arda-pq-release-witness | - |  |  |
| equivocation_hf_conflicting_votes | green | equivocation:hf:Byron230686.arda-pq-policy-witness | - |  | equivocating hf discarded; acer+github+cf still satisfy 3-of-4 |
| equivocation_hf_leaves_only_two | insufficient | approvals 2 < k 3; equivocation:hf:Byron230686.arda-pq-policy-witness | - |  |  |
| equivocation_acer_approve_and_reject | insufficient | missing_required:acer:debian-1; equivocation:acer:debian-1 | - |  |  |
| equivocation_hf_across_gradings_replay_cache | green | equivocation:hf:Byron230686.arda-pq-policy-witness | - |  |  |
| stale_expired_github_vote | insufficient | approvals 2 < k 3 | github:vote_expired |  |  |
| wrong_round_id_github | insufficient | approvals 2 < k 3 | github:round_mismatch |  |  |
| wrong_nonce_github | insufficient | approvals 2 < k 3 | github:round_mismatch |  |  |
| replayed_round_nonce_from_earlier_round | invalid_request | round_nonce_reused | - |  |  |
| bad_signature_acer | insufficient | missing_required:acer:debian-1 | acer:bad_signature |  |  |
| bad_signature_hf | insufficient | approvals 2 < k 3 | hf:bad_signature |  |  |
| bad_signature_github | insufficient | approvals 2 < k 3 | github:bad_signature |  |  |
| bad_signature_cf | insufficient | approvals 2 < k 3 | cf:bad_signature |  |  |
| wrong_key_id_github | insufficient | approvals 2 < k 3 | github:key_id_mismatch |  |  |
| vote_policy_sha_mismatch_github | insufficient | approvals 2 < k 3 | github:policy_mismatch |  |  |
| request_policy_sha_mismatch | invalid_request | request_policy_sha_mismatch | - |  |  |
| routine_tier_vote_in_admission_round | insufficient | approvals 2 < k 3 | github:policy_mismatch |  |  |
| fewer_than_3_distinct_failure_domains | insufficient | too_few_domains | - |  | test policy puts github in the hf failure domain; 3 approvals span 2 domains |
| missing_rekor_anchor | green | - | - | blocked (anchor_required) | grade_quorum reports anchor_required=true but still returns green; the activation gate blocks with anchor_required |
| rekor_anchor_for_different_certificate | green | - | - | blocked (anchor_certificate_mismatch) |  |
| rekor_anchor_not_cryptographically_verified | green | - | - | blocked (anchor_unverified) |  |
| cf_unsigned_refusal_acer_github_only | insufficient | approvals 2 < k 3 | - |  | CF route returned HTTP 422 checks_failed unsigned=true leaf_spent=false, signer calls 0; no cf vote reaches the grader |
| cf_unsigned_refusal_acer_hf_github | green | - | - |  | CF refusal is not a reject vote, so it does not veto; 3 other approvals suffice |
| cf_leaf_budget_refusal_reserved_leaf_acer_hf_only | insufficient | approvals 2 < k 3 | - |  | CF route returned HTTP 429 leaf_budget reason=reserved_leaf leaf_spent=false, signer calls 0 |
| cf_leaf_budget_refusal_epoch_quota_acer_hf_only | insufficient | approvals 2 < k 3 | - |  | CF route returned HTTP 429 leaf_budget reason=epoch_quota leaf_spent=false, signer calls 0 |
| cf_leaf_budget_refusal_emergency_reserve_acer_hf_only | insufficient | approvals 2 < k 3 | - |  | CF route returned HTTP 429 leaf_budget reason=emergency_reserve leaf_spent=false, signer calls 0 |
| cf_leaf_budget_refusal_acer_hf_github | green | - | - |  | budget refusal yields no cf vote; acer+hf+github still green |
