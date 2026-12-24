#!/usr/bin/env bash
# ARDA GEN18.x (#6) — Read-only Hybrid PQ Transport Probe (SSH KEX + TLS 1.3 X25519MLKEM768)
# Usage:
#   bash probe_pq_transport.sh                     # local capability check (no network)
#   bash probe_pq_transport.sh 127.0.0.1:3443      # also probe a TLS 1.3 endpoint
set -euo pipefail

TARGET="${1:-}"
echo "=== ARDA GEN18.x PQ TRANSPORT PROBE ==="
echo "openssl: $(openssl version)"
echo "ssh: $(ssh -V 2>&1)"

echo "--- SSH KEX capability ---"
if ssh -Q kex 2>/dev/null | grep -qx 'mlkem768x25519-sha256'; then
  echo "SSH_KEX_MLKEM768X25519=SUPPORTED"
else
  echo "SSH_KEX_MLKEM768X25519=MISSING"
fi

echo "--- OpenSSL TLS 1.3 hybrid group capability ---"
if openssl list -tls-groups 2>/dev/null | grep -q 'X25519MLKEM768'; then
  echo "TLS_GROUP_X25519MLKEM768=SUPPORTED"
else
  echo "TLS_GROUP_X25519MLKEM768=MISSING"
fi

echo "NOTE: Tailscale/WireGuard mesh uses classical Curve25519 (NOT PQ)."

if [ -n "$TARGET" ]; then
  echo "--- Live TLS 1.3 probe: $TARGET ---"
  OUT="$(openssl s_client -connect "$TARGET" -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 || true)"
  NEG="$(printf '%s\n' "$OUT" | grep -E 'Server Temp Key|Negotiated TLS1.3 group|Protocol|Cipher' || true)"
  printf '%s\n' "$NEG"
  if printf '%s\n' "$OUT" | grep -qi 'X25519MLKEM768'; then
    echo "LIVE_TLS_HYBRID_PQ=NEGOTIATED ($TARGET)"
  else
    echo "LIVE_TLS_HYBRID_PQ=NOT_NEGOTIATED ($TARGET)"
  fi
fi
