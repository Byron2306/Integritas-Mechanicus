#!/usr/bin/env bash
# GEN16 G6d (ROOT): Create /etc/arda/gen16-admission (leaving gen14/gen15 untouched), AND
# pre-provision /var/lib/arda/gen16-admission (0700 root:root) + fresh empty review.sqlite3
# (0600 root:root) — preventing gen15 attempts 1 & 2 (which wasted leaves 8 & 9).
#   sudo bash g16-50-install-approval.sh --verify-only <pem-sha> <req-sha> <ctx-sha> <enr-sha>
#   sudo bash g16-50-install-approval.sh --apply       <pem-sha> <req-sha> <ctx-sha> <enr-sha>
set -euo pipefail

MODE="${1:---verify-only}"
shift || true
STAMP="${G16_STAMP:-$(date +%Y%m%dT%H%M%S)}"
OPHOME="$(eval echo "~${SUDO_USER:-$USER}")"
LOGDIR="${G16_LOGDIR:-$OPHOME/gen16-admission-$STAMP}"
mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/g16-50.log") 2>&1

echo "=== g16-50 ($MODE) | $(date -Iseconds) | host=$(hostname) | uid=$(id -u) ==="
echo "log: $LOGDIR/g16-50.log"

[[ $# -eq 4 ]] || { echo "usage: $0 --verify-only|--dry-run|--apply <pem-sha> <req-sha> <ctx-sha> <enr-sha>"; exit 2; }
PEM_SHA="$1"; REQ_SHA="$2"; CTX_SHA="$3"; ENR_SHA="$4"

OUT="${G16_OUT:-$OPHOME/arda-gen16-prep/out}"
S="/etc/arda/gen15-admission"
D="/etc/arda/gen16-admission"
RD="/var/lib/arda/gen16-admission"

check_inputs() {
  for pair in \
    "$OUT/gen16-permit-public.pem:$PEM_SHA" \
    "$OUT/g16-request.json:$REQ_SHA" \
    "$OUT/g16-approved-context.json:$CTX_SHA" \
    "$OUT/enrollment.json:$ENR_SHA"; do
    local f="${pair%%:*}" want="${pair##*:}" got
    [[ -r "$f" ]] || { echo "FAIL missing $f"; return 1; }
    got="$(sha256sum "$f" | awk '{print $1}')"
    [[ "$got" == "$want" ]] || { echo "FAIL $f sha $got != $want"; return 1; }
    echo "ok   $f ($got)"
  done
  for f in openssl.sha256 r13-ak-public.pem r13-verifier-public.pem rekor-policy.json sigstore-trust.json approved-pcrs.json; do
    [[ -r "$S/$f" ]] || { echo "FAIL missing $S/$f"; return 1; }
  done
  echo "ok   all 6 inherited gen15 approval files readable in $S"
}

case "$MODE" in
  --verify-only)
    check_inputs
    ;;
  --dry-run)
    check_inputs
    echo "DRY-RUN would: snapshot existing $D/$RD if present, install $D (11 files + evidence/), provision $RD (0700) + empty $RD/review.sqlite3 (0600), write rollback stamp"
    ;;
  --apply)
    [[ "$(id -u)" == 0 ]] || { echo "REFUSE: run as root (sudo)"; exit 1; }
    check_inputs
    RPK="$(/usr/bin/python3 -c 'import json;print(json.load(open("/etc/arda/production-profile.json"))["release_public_key"])')"
    case "$(readlink -f "$RPK")" in "$D"/*) echo "REFUSE: production-profile points into $D"; exit 1 ;; esac
    BAK=""
    if [[ -e "$D" ]]; then
      BAK="$LOGDIR/snapshots/gen16-admission.etc.pre"
      cp -a "$D" "$BAK"
      echo "snapshot $D -> $BAK"
    fi
    install -d -m 755 -o root -g root "$D"
    inst() {
      install -m "$4" -o root -g root "$1" "$D/$2.new"
      mv -f "$D/$2.new" "$D/$2"
      [[ "$(sha256sum "$D/$2" | awk '{print $1}')" == "$3" ]]
      echo "installed $D/$2  $3"
    }
    inst "$OUT/gen16-permit-public.pem"   release-public.pem    "$PEM_SHA" 644
    inst "$OUT/g16-request.json"          reviewed-request.json "$REQ_SHA" 644
    inst "$OUT/g16-approved-context.json" approved-context.json "$CTX_SHA" 644
    printf '%s\n' "$CTX_SHA" > "$D/approved-context.sha256.new"
    chmod 644 "$D/approved-context.sha256.new"
    mv -f "$D/approved-context.sha256.new" "$D/approved-context.sha256"
    inst "$OUT/enrollment.json"           enrollment.json       "$ENR_SHA" 600
    for f in openssl.sha256 r13-ak-public.pem r13-verifier-public.pem rekor-policy.json sigstore-trust.json; do
      install -m 644 -o root -g root "$S/$f" "$D/$f"
      echo "copied $D/$f  $(sha256sum "$D/$f" | awk '{print $1}')"
    done
    PCRS_SRC="${G16_APPROVED_PCRS:-$OPHOME/arda-gen15-prep/out/pcr11-rebaseline-gen15-20261214T214604/approved-pcrs.json}"
    if [[ -f "$PCRS_SRC" ]]; then
      install -m 644 -o root -g root "$PCRS_SRC" "$D/approved-pcrs.json"
      echo "installed $D/approved-pcrs.json  $(sha256sum "$D/approved-pcrs.json" | awk '{print $1}')  (from $PCRS_SRC)"
    else
      install -m 644 -o root -g root "$S/approved-pcrs.json" "$D/approved-pcrs.json"
      echo "copied $D/approved-pcrs.json  $(sha256sum "$D/approved-pcrs.json" | awk '{print $1}')  (fallback from $S)"
    fi
    install -d -m 700 -o root -g root "$D/evidence"
    if [[ -e "$RD" ]]; then
      cp -a "$RD" "$LOGDIR/snapshots/gen16-admission.var.pre"
      echo "snapshot $RD -> $LOGDIR/snapshots/gen16-admission.var.pre"
    fi
    install -d -m 700 -o root -g root "$RD"
    if [[ ! -e "$RD/review.sqlite3" ]]; then
      install -m 600 -o root -g root /dev/null "$RD/review.sqlite3"
      echo "provisioned fresh empty $RD/review.sqlite3 (0600 root:root)"
    else
      chmod 600 "$RD/review.sqlite3"
      chown root:root "$RD/review.sqlite3"
      echo "verified existing $RD/review.sqlite3 (size=$(stat -c %s "$RD/review.sqlite3"))"
    fi
    cat > "$LOGDIR/g16-50.ROLLBACK-STAMP" <<EOF
STAMP=$STAMP
ROLLBACK=sudo rm -rf $D $RD ${BAK:+&& sudo cp -a $BAK $D}
EOF
    cp -a "$LOGDIR/g16-50.ROLLBACK-STAMP" "$OPHOME/gen16-admission-ROLLBACK-STAMP-g16-50"
    echo "=== g16-50 apply DONE | rollback stamp: $LOGDIR/g16-50.ROLLBACK-STAMP ==="
    ;;
  *)
    echo "usage: $0 --verify-only|--dry-run|--apply <pem-sha> <req-sha> <ctx-sha> <enr-sha>"; exit 2 ;;
esac
