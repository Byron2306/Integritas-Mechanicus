# gen16 quorum — cost table and CF HSS leaf budget

Prices are list prices as known on 15 Dec 2026; re-check each provider's pricing page before enabling anything.
Nothing in this branch spent anything. "Byron's go" = needs explicit approval before the first real call.

## Per-witness cost

| Witness | Fixed cost | Per vote | Scarce resource | Latency (typ.) | Tier | Needs Byron's go for |
|---|---|---|---|---|---|---|
| acer (verifier :8766) | electricity; Byron's laptop | ~0 (one HTTPS call over the tailnet) | availability (laptop asleep/off) | < 2 s | routine + admission (required) | Acer hardening patch; Acer SSH access |
| hf (Space arda-pq-policy-witness, SLH-DSA-SHA2-192s) | $0 on free "CPU basic" hardware (HF Pro does not change that); paid hardware only if upgraded | $0; SLH-DSA-192s sign ≈ 0.1–1 s CPU, signature ≈ 16 KB | none (stateless keys); free Spaces sleep after ~48 h idle → cold start 30–120 s | 1 s warm / ≤ 2 min cold | routine + admission | Space push (route + pins), Space variable ARDA_HF_QUORUM_POLICY_SHA256 |
| gh (arda-pq-witnesses workflow) | $0 — repo is PUBLIC (checked 15 Dec 2026), standard GitHub-hosted runners are free for public repos | ≈ 1 runner-minute, $0 | Actions queue; for admission a human reviewer | 30 s–3 min (routine); reviewer-bound (admission) | routine + admission | new workflow file, environments arda-quorum-routine / arda-quorum-admission, environment secret |
| cf (HSS Worker, H10) | existing Worker plan; one extra route adds no fixed cost | 1 Worker request (free plan: 100k/day) + **1 HSS leaf** + 1 GitHub burn-marker write | **leaves: 1024 total per key, non-renewable** | < 1 s + burn-marker round trip | admission only | wrangler deploy of the route, env ARDA_CF_QUORUM_POLICY_SHA256, every leaf spent |
| rekor (public log) | $0 (public-good instance, no SLA) | $0; entry is public and permanent | rate limits; entries can't be removed | 1–5 s | admission certificate anchor | each entry (public, permanent) |

Routine tier (2-of-3 acer/hf/gh) costs **$0 per grade and spends no leaf and no Rekor entry**.
Admission tier (3-of-4 + Rekor) costs **1 leaf + 1 Rekor entry per attempt** (+ at most 1 more of each on a retry).

## CF HSS leaf budget (key epoch 2, expires 13 Jan 2027)

| Leaves | Use | Status |
|---|---|---|
| 0 | original registration (Nov 2026) | spent |
| 1–6 | gen14 rehearsals / votes | spent |
| 7 | epoch-2 renewal registration | spent (renewal) |
| **8** | **gen15 admission vote** | **RESERVED — this branch never touches it** (guard: firstQuorumLeaf = 9) |
| 9–895 | usable for gen16+: epoch renewals + admission-tier quorum votes | 887 leaves |
| 896–1023 | emergency reserve (128): key rotation/replacement, quarantine recovery | never auto-spent (guard: emergencyReserve = 128) |

Planned consumption per year (one key):

| Item | Leaves/year |
|---|---|
| enrollment renewal, every 30 days (13 Jan 2027 is the next) | 12–13 |
| generation admissions (≈ 1/month at the gen14→gen15 pace) incl. one retry each | ≤ 24 |
| release-authority quorum votes (cap 6 per epoch in the guard) | ≤ 78 worst case |
| **total worst case** | **≈ 115/year → 887 usable leaves ≈ 7.7 years** |

Why cf is not in the routine tier: at 1–3 boot grades/day the usable 887 leaves would last 0.8–2.4 years, every grade
would need a GitHub burn marker, and a burn-marker or CF hiccup would quarantine the key. Rotation planning starts
when fewer than 256 usable leaves remain.

## One-off engineering (no spend)

| Item | Effort |
|---|---|
| grader wiring of verdict_quorum.py in valinor_os_grade_live.py (shadow mode) | small; unmeasured file, no reboot |
| gen16 request builder on the Lenovo (quote with qualifyingData = H(nonce), PCRs 0,1,4,7,8,9,11) | medium |
| Acer hardening (own checkquote, baseline, nonce) | medium; Acer access |
| HSS/SLH-DSA verifiers in the grader (inject: CF repo's Python HSS verifier, pyspx) | small |
