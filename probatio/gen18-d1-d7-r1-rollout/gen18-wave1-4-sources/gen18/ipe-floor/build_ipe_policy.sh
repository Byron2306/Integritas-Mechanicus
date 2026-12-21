#!/usr/bin/env bash
# Offline Linux 6.12 IPE policy syntax checker & SHA-256 manifest builder (never touches /sys/kernel/security/ipe).
set -euo pipefail
POLICY="${1:-gen18/ipe-floor/arda-ipe-policy.txt}"
[ -f "$POLICY" ] || { echo "FAIL: missing policy $POLICY" >&2; exit 1; }
grep -qF 'policy_name="arda_gen18_ipe_floor" policy_version=' "$POLICY"
grep -qE "^DEFAULT action=ALLOW$" "$POLICY"
grep -qE "^op=EXECUTE fsverity_signature=TRUE action=ALLOW$" "$POLICY"
SHA=$(sha256sum "$POLICY" | awk '{print $1}')
echo "IPE_POLICY_CHECK=PASS policy=$POLICY sha256=$SHA"
