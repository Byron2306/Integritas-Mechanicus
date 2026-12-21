#!/usr/bin/env bash
# ARDA Gen18 Phase 2 Post-Activation Verification + Gen18 R1 72h Epoch Policy Generator
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "FAIL: run with sudo so root-only ARDA state & credentials can be verified." >&2
  exit 1
fi

GEN18_DST="/usr/local/libexec/arda/foedus/gen18"
P2_DIR="/data/byron/PROBATIO-GEN18-ROLLOUT-PREP/phase2"
R24_DST="$GEN18_DST/r24"
NOW_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
NOW_SAST="$(TZ=Africa/Johannesburg date +%Y-%m-%dT%H:%M:%S+02:00)"
TARGET_72H_UTC="$(date -u -d "+72 hours" +%Y-%m-%dT%H:%M:%SZ)"
TARGET_72H_SAST="$(TZ=Africa/Johannesburg date -d "+72 hours" +%Y-%m-%dT%H:%M:%S+02:00)"

echo "=================================================================="
echo "ARDA GEN18 PHASE 2 POST-ACTIVATION VERIFICATION ($NOW_SAST SAST)"
echo "=================================================================="

echo ""
echo "1. [Wave 1] Audit RingBuf Consumer:"
echo "  enabled=$(systemctl is-enabled arda-audit-ringbuf.service 2>/dev/null || true)"
echo "  active=$(systemctl is-active arda-audit-ringbuf.service 2>/dev/null || true)"
echo "  bpf_ringbuf_pinned=$([ -e /sys/fs/bpf/arda/arda_audit_ringbuf ] && echo YES || echo NO)"

echo ""
echo "2. [Wave 2] CUSTODIA CREDENTIALIUM & 56-byte C ABI Quorum State:"
stat -c "  %a %U:%G %n" /etc/arda/credentials /etc/arda/credentials/hf-client.token /etc/arda/credentials/hf-gateway-bearer.token 2>&1 || true
if [ -f /var/lib/arda/gen18/quorum_state_v1.json ]; then
  python3 -IB "$P2_DIR/gen18_phase2_json.py" quorum-state --file /var/lib/arda/gen18/quorum_state_v1.json || true
else
  echo "  [WARN] /var/lib/arda/gen18/quorum_state_v1.json not found yet"
fi

echo ""
echo "3. [Wave 3] Permissive IPE Floor:"
if [ -d /sys/kernel/security/ipe ]; then
  echo "  securityfs=PRESENT enforce=$(cat /sys/kernel/security/ipe/enforce 2>/dev/null || echo unknown)"
  echo "  policies=$(ls -1 /sys/kernel/security/ipe/policies 2>/dev/null | tr '\n' ' ')"
else
  echo "  securityfs=ABSENT"
fi

echo ""
echo "4. [Wave 4] Portable Proofs (RATS/EAT + C2SP tlog-tiles):"
echo "  timer=$(systemctl is-active arda-gen18-portable-proofs.timer 2>/dev/null || true)"
if [ -f /var/lib/arda/gen18/portable-proofs/portable-proofs-receipt.json ]; then
  python3 -IB "$P2_DIR/gen18_phase2_json.py" portable-proofs --file /var/lib/arda/gen18/portable-proofs/portable-proofs-receipt.json || true
else
  echo "  [WARN] portable-proofs-receipt.json not found"
fi

echo ""
echo "5. [BEAST R24C] Crystal Compute Native Bridge Self-Test:"
if [ -f "$R24_DST/beast_crystal_r24c.py" ]; then
  SELFTEST_JSON="$(python3 -IB "$R24_DST/beast_crystal_r24c.py" --self-test --lib-dir "$R24_DST" 2>&1 || true)"
  printf '%s' "$SELFTEST_JSON" | python3 -IB "$P2_DIR/gen18_phase2_json.py" r24c-selftest || echo "  [WARN] BEAST R24C self-test did not report ok=true"
else
  echo "  [WARN] $R24_DST/beast_crystal_r24c.py not installed (Phase 2 --beast-r24c not applied or rolled back)"
fi

echo ""
echo "6. Live arda-grade (HW + SW + 2/2 Quorum):"
GRADE_JSON="$(arda-grade 2>/dev/null || true)"
printf '%s' "$GRADE_JSON" | python3 -IB "$P2_DIR/gen18_phase2_json.py" grade-summary || true

echo ""
echo "7. Gen18 R1 72-Hour Qualification Epoch Policy (save to /var/lib/arda/qualification/gen18-r1-policy.json):"
cat <<EOF
{
  "schema": "arda.qualification.r1_policy.v1",
  "policy_name": "AETERNITAS Requalification R1 (Gen18 + Crystal R24C)",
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
