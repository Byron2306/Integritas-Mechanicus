# gen16/quorum — k-of-n remote witness quorum (offline, NOT deployed)

* QUORUM-DESIGN.md — threat model, witnesses, recommended quorum, binding, freshness, failure modes, rollout.
* COST.md — cost table and CF HSS leaf budget.
* schema/ — arda.quorum.vote.v1 and arda.quorum.policy.v1 JSON schemas.
* verdict_quorum.py — grader-side module: canonical JSON, request/vote/policy digests, replay cache, grade_quorum().
* witnesses/common/witness_core.py — shared reference checks (TPMS_ATTEST parse, AK signature, pinned baseline).
* witnesses/hf-space/ — reference route for the HF Space (stdlib http.server, SLH-DSA via pyspx hook).
* witnesses/github/ — reference workflow (.draft, outside .github/ so it never runs here) + run_vote.py.
* witnesses/cloudflare/ — reference Worker route with the leaf-budget guard; signing is the injected GuardedHssSigner.

Tests (offline):

    cd gen16/quorum && python3 -m unittest discover -s tests          # 46 tests
    node --test gen16/quorum/witnesses/cloudflare/quorum-vote.test.mjs # 8 tests (run from the repo root)
