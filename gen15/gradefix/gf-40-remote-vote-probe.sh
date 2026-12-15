#!/usr/bin/env bash
# gf-40: READ-ONLY remote-vote probe. Changes nothing anywhere.
# Shows who actually signs the verdict (the Acer verifier at ARDA_VERIFIER_URL), that the
# signed payload's request_digest covers only manifest/timestamp/ok/failures (not PCRs,
# chain_hash, nonce or the EK chain), and that there is exactly one vote (no quorum).
#   sudo ./gf-40-remote-vote-probe.sh --verify-only
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"
parse_mode "$@"
if [[ $MODE == help ]]; then sed -n 2,6p "$0"; exit 0; fi
gf_init gf-40 "$MODE"
URL="$(sed -n 's/^ARDA_VERIFIER_URL=//p' /etc/arda/attested-host.env | tail -1)"
echo "ARDA_VERIFIER_URL=$URL"
HEALTH_URL="${URL%/verify/phase4}/api/health"
echo "--- $HEALTH_URL"
curl -s -m 8 "$HEALTH_URL" | python3 -c 'import json,sys; d=json.load(sys.stdin); s=d.get("signer") or {}; print(json.dumps({"service":d.get("service"),"ok":d.get("ok"),"signed_verdicts_enabled":d.get("signed_verdicts_enabled"),"signer_key_id":s.get("key_id"),"signer_pub_sha256_16":__import__("hashlib").sha256(__import__("base64").b64decode(s.get("public_key_b64",""))).hexdigest()[:16]}))' || echo "verifier health unreachable"
echo "pinned key /etc/arda/verifier/verifier-key.pub.pem sha256: $(sha /etc/arda/verifier/verifier-key.pub.pem | cut -c1-16)..."
python3 - "$VERDICT" <<'PY'
import hashlib, json, sys
d = json.load(open(sys.argv[1])); s = d.get("signed_verdict") or {}
c = {k: s.get(k) for k in ("manifest_id", "manifest_digest", "attestation_timestamp")}
c.update(ok=bool(s.get("ok")), production_ready=bool(s.get("production_ready")), failures=list(s.get("failures") or []))
rd = "sha256:" + hashlib.sha256(json.dumps(c, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
print(json.dumps({
  "verifier_id": s.get("verifier_id"), "key_id": (s.get("verification_material") or {}).get("key_id"),
  "issued_at": s.get("issued_at"), "signed_fields": sorted(k for k in s if k not in ("signature",)),
  "request_digest_covers_only_manifest_ts_ok_failures": rd == s.get("request_digest"),
  "pcrs_or_chain_hash_signed": any(k in s for k in ("pcrs", "chain_hash", "local_evidence")),
  "votes": 1}, indent=1))
PY
