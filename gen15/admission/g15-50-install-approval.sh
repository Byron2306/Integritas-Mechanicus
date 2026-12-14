#!/bin/bash
# GEN15 G6d. ROOT. PREPARED, NOT RUN. Creates /etc/arda/gen15-admission (the gen14 directory is NOT touched)
# from the reviewed files, each checked against the SHA-256 Byron reviewed (passed on the command line).
#   sudo bash g15-50-install-approval.sh <permit-pem-sha> <request-sha> <context-sha> <enrollment-sha>
# Unchanged inputs are copied from /etc/arda/gen14-admission with their current hashes printed.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
OUT=/home/byron/arda-gen15-prep/out; S=/etc/arda/gen14-admission; D=/etc/arda/gen15-admission
[ $# = 4 ] || { echo "usage: $0 <pem-sha> <request-sha> <context-sha> <enrollment-sha>"; exit 1; }
RPK=$(/usr/bin/python3 -c 'import json;print(json.load(open("/etc/arda/production-profile.json"))["release_public_key"])')
case "$(readlink -f "$RPK")" in "$D"/*) echo "REFUSED: production-profile points into $D"; exit 1;; esac
if [ -e "$D" ]; then B=$D.bak-$(date +%Y%m%dT%H%M%S); cp -a "$D" "$B"; echo "backup: $B"; fi
install -d -m 755 -o root -g root "$D"
inst() {  # src dst expected-sha mode
  [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$3" ] || { echo "REFUSED: $1 does not match $3"; exit 1; }
  install -m "$4" -o root -g root "$1" "$D/$2.new" && mv -f "$D/$2.new" "$D/$2"
  [ "$(sha256sum "$D/$2" | cut -d' ' -f1)" = "$3" ] && echo "installed $2  $3"
}
inst "$OUT/gen15-permit-public.pem"    release-public.pem     "$1" 644
inst "$OUT/g15-request.json"           reviewed-request.json  "$2" 644
inst "$OUT/g15-approved-context.json"  approved-context.json  "$3" 644
printf '%s\n' "$3" > "$D/approved-context.sha256.new"; chmod 644 "$D/approved-context.sha256.new"; mv -f "$D/approved-context.sha256.new" "$D/approved-context.sha256"
inst "$OUT/enrollment.json"            enrollment.json        "$4" 600
# D1(a): approved-pcrs.json is the PCR 11 re-baselined set (policy a032e84c), checked against the hash Byron reviewed; the gen14 file (b3e9b811) must NOT be copied.
inst "$OUT/pcr11-rebaseline-20261214-v3/approved-pcrs.json" approved-pcrs.json 143d881812812b15c3ad39d0c067c2eeebcf6a7f65961cdf307407ca96b040b8 644
for f in openssl.sha256 r13-ak-public.pem r13-verifier-public.pem rekor-policy.json sigstore-trust.json; do
  install -m 644 -o root -g root "$S/$f" "$D/$f"; echo "copied $f  $(sha256sum "$D/$f" | cut -d' ' -f1)"
done
install -d -m 700 -o root -g root "$D/evidence"
for p in / /etc /etc/arda "$D"; do stat -c '%U %a %n' "$p"; done
echo "rollback: rm -rf $D ${B:+&& cp -a $B $D}"
