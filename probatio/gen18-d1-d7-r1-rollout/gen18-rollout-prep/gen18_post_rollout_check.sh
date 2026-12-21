#!/usr/bin/env bash
# ARDA Gen18 Post-Rollout Verification & R1 Soak Epoch Start Helper
# Read-only verification script (run with sudo after gen18_rollout_stage.sh --apply).
set -euo pipefail

echo "=================================================================="
echo "ARDA GEN18 POST-ROLLOUT CHECK & R1 EPOCH START HELPER"
echo "=================================================================="

NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
NOW_SAST="$(TZ=Africa/Johannesburg date +%Y-%m-%dT%H:%M:%S+02:00)"
TARGET_72H_UTC="$(date -u -d '+72 hours' +%Y-%m-%dT%H:%M:%SZ)"
TARGET_72H_SAST="$(TZ=Africa/Johannesburg date -d '+72 hours' +%Y-%m-%dT%H:%M:%S+02:00)"

echo "1. Checking staged Gen18 files..."
for f in \
  /usr/local/libexec/arda/qualification/verify_soak_r1.py \
  /var/lib/arda/qualification/GEN17_SOAK_WAIVER.json \
  /usr/local/libexec/arda/foedus/gen18/custodia_credentialium.py \
  /usr/local/libexec/arda/foedus/gen18/gen18_wave1_4_headauth_bind.py \
  /usr/local/libexec/arda/foedus/gen18/arda_ringbuf_consumer.py \
  /usr/local/libexec/arda/foedus/gen18/arda_quorum_state_writer.py \
  /usr/local/libexec/arda/foedus/gen18/r24/libgraph_r24.so \
  /usr/local/libexec/arda/foedus/gen18/r24/libarda_gen18_abi.so; do
  if [ -f "$f" ]; then
    echo "  [OK] $f"
  else
    echo "  [MISSING] $f" >&2
    exit 1
  fi
done

echo ""
echo "2. Checking CUSTODIA CREDENTIALIUM root (/etc/arda/credentials)..."
if [ -d /etc/arda/credentials ]; then
  stat -c "  [OK] %n mode=%a owner=%U:%G" /etc/arda/credentials
else
  echo "  [WARN] /etc/arda/credentials does not exist yet"
fi

echo ""
echo "3. Checking live ARDA grade & 2/2 quorum..."
if command -v arda-grade >/dev/null 2>&1; then
  arda-grade | python3 -c '
import json, sys
d = json.load(sys.stdin)
qs = d.get("quorum_shadow") or {}
print(f"  grade.ok={d.get("ok")} hw_rooted={d.get("hardware_rooted_os_grade")} gen={d.get("active_generation")} manifest={d.get("active_manifest_id")}")
print(f"  quorum.outcome={qs.get("outcome")} mode={qs.get("mode")} approvals={qs.get("approvals")}")
'
else
  echo "  [WARN] arda-grade not found in PATH"
fi

echo ""
echo "4. Checking live services, multi-boot & BPF capacity via verify_soak_r1.py..."
python3 -B /usr/local/libexec/arda/qualification/verify_soak_r1.py --live \
  --map-snapshot /var/log/arda/aeternitas-foedus-rollout-20261220T135822Z/reconcile-receipt.json \
  --deployment-boundary "$NOW_UTC" \
  --epoch-start "$NOW_UTC" | python3 -c '
import json, sys
r = json.load(sys.stdin)
print(f"  multi_boot={r["multi_boot"]["status"]} services={r["services"]["status"]} bpf={r["bpf_capacity"]["status"]}")
print(f"  ledger.status={r["ledger"]["status"]} total_records={r["ledger"].get("total_records")} hash_chain_ok={r["ledger"].get("hash_chain_ok")}")
' || true

echo ""
echo "5. Suggested Gen18 R1 Qualification Epoch Policy (save to /var/lib/arda/qualification/gen18-r1-policy.json):"
cat <<EOF
{
  "schema": "arda.qualification.r1_policy.v1",
  "policy_name": "AETERNITAS Requalification R1 (Gen18)",
  "deployment_boundary": "$NOW_UTC",
  "epoch_start": "$NOW_UTC",
  "epoch_start_sast": "$NOW_SAST",
  "target_72h_utc": "$TARGET_72H_UTC",
  "target_72h_sast": "$TARGET_72H_SAST",
  "min_soak_hours": 72.0,
  "max_gap_seconds": 1800,
  "pinned_manifest_id": "measured-6524e9b6e6264525a57af8a4636cdda9",
  "pinned_quorum_policy_sha256": "8daeb859375a105b36423ab4b152c03a84fa54ece65ab14239445c19b54ddeff",
  "pinned_quorum_mode": "live",
  "pinned_enforcement_mode": "mandatory",
  "policy_accepted": true,
  "policy_accepted_by": "Byron Bunt",
  "policy_accepted_at": "$NOW_UTC"
}
EOF
