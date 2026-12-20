#!/usr/bin/env bash
# install-foedus-sophia.sh — Snapshot + log + rollback installer for persistent FOEDUS enrolment & Sophia enforcement.
#
# 0 spend: never contacts Cloudflare, Rekor, GitHub or any external provider.
# Does not touch ring0 (cgroup 3260/3303) or measured system binaries.
#
# Usage:
#   bash install-foedus-sophia.sh --dry-run
#   sudo bash install-foedus-sophia.sh --apply [--generation N]   # default: live generation from /run/arda/ring0-restore.json
#   sudo bash install-foedus-sophia.sh --rollback <LOGDIR|STAMP>
#   bash install-foedus-sophia.sh --status
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

MODE=""
ROLLBACK_ARG=""
GENERATION=""   # empty = detect live ARDA measured generation (ring0-restore.json)

while (($#)); do
  case "$1" in
    --dry-run) MODE="dry-run" ;;
    --apply) MODE="apply" ;;
    --rollback) MODE="rollback"; ROLLBACK_ARG="${2:-}"; shift ;;
    --status) MODE="status" ;;
    --generation) GENERATION="${2:-}"; shift ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done

[[ -n "$MODE" ]] || { echo "Usage: $0 --dry-run | --apply | --rollback <LOGDIR|STAMP> | --status" >&2; exit 2; }

OPERATOR="${SUDO_USER:-$(id -un)}"
OP_HOME="$(getent passwd "$OPERATOR" | cut -d: -f6)"
STAMP="$(date +%Y%m%dT%H%M%S)"
LOGDIR="$OP_HOME/gen16-foedus-sophia-$STAMP"

# Target paths
SOPHIA_BIN_DIR="/usr/local/libexec/arda/sophia"
SOPHIA_BIN="$SOPHIA_BIN_DIR/sophia-sentinel"
FOEDUS_LIB_DIR="/usr/local/libexec/arda/foedus"
FOEDUS_ETC_DIR="/etc/arda/foedus"
AUTH_KEY="$FOEDUS_ETC_DIR/authority.key"
AUTH_PUB="$FOEDUS_ETC_DIR/authority.pub.pem"
EXEC_MANIFEST="$FOEDUS_ETC_DIR/sophia-exec-manifest.json"
FOEDUS_VAR_DIR="/var/lib/arda/foedus"
SOPHIA_STATE_DIR="/var/lib/arda-sophia"
GRADE_SVC_DIR="/usr/lib/arda/src/arda_os/backend/services"
GRADE_LIVE="$GRADE_SVC_DIR/valinor_os_grade_live.py"
GRADE_READER_DST="$GRADE_SVC_DIR/foedus_grade_reader.py"
SYSTEMD_DIR="/etc/systemd/system"

UNITS=(
  "arda.slice"
  "arda-sophia.slice"
  "arda-sophia.service"
  "arda-sophia-foedus-refresh.service"
  "arda-sophia-foedus-refresh.timer"
  "arda-sophia-retire.service"
)

SNAPSHOT_PATHS=(
  "$SOPHIA_BIN"
  "$FOEDUS_LIB_DIR"
  "$EXEC_MANIFEST"
  "$GRADE_LIVE"
  "$GRADE_READER_DST"
  "$SYSTEMD_DIR/arda.slice"
  "$SYSTEMD_DIR/arda-sophia.slice"
  "$SYSTEMD_DIR/arda-sophia.service"
  "$SYSTEMD_DIR/arda-sophia-foedus-refresh.service"
  "$SYSTEMD_DIR/arda-sophia-foedus-refresh.timer"
  "$SYSTEMD_DIR/arda-sophia-retire.service"
)

need_root() {
  (( EUID == 0 )) || { echo "REFUSE: --$MODE requires root (sudo)" >&2; exit 1; }
}

if [[ "$MODE" == "status" ]]; then
  echo "=== arda-sophia.service ==="
  systemctl status arda-sophia.service --no-pager 2>&1 || true
  echo "=== arda-sophia-foedus-refresh.timer ==="
  systemctl status arda-sophia-foedus-refresh.timer --no-pager 2>&1 || true
  echo "=== sophia-current.json ==="
  cat "$FOEDUS_VAR_DIR/sophia-current.json" 2>&1 || true
  exit 0
fi

if [[ "$MODE" == "rollback" ]]; then
  need_root
  [[ -n "$ROLLBACK_ARG" ]] || { echo "REFUSE: --rollback needs <LOGDIR|STAMP>" >&2; exit 2; }
  if [[ -d "$ROLLBACK_ARG" ]]; then
    RDIR="$ROLLBACK_ARG"
  elif [[ -d "$OP_HOME/gen16-foedus-sophia-$ROLLBACK_ARG" ]]; then
    RDIR="$OP_HOME/gen16-foedus-sophia-$ROLLBACK_ARG"
  else
    echo "REFUSE: rollback dir not found: $ROLLBACK_ARG" >&2
    exit 1
  fi
  [[ -f "$RDIR/rollback.stamp" ]] || { echo "REFUSE: rollback.stamp missing in $RDIR" >&2; exit 1; }
  echo "=== ROLLBACK from $RDIR ($(date -Is)) ==="
  systemctl disable --now arda-sophia-foedus-refresh.timer 2>/dev/null || true
  systemctl disable --now arda-sophia.service 2>/dev/null || true
  systemctl stop arda-sophia-retire.service 2>/dev/null || true
  if [[ -x "$FOEDUS_LIB_DIR/sophia-retire" ]]; then
    "$FOEDUS_LIB_DIR/sophia-retire" --apply || true
  fi
  while IFS=$'\t' read -r state orig snap; do
    [[ -n "$orig" ]] || continue
    if [[ "$state" == "PRESENT" && -e "$RDIR/snapshots/$snap" ]]; then
      rm -rf "$orig"
      cp -a "$RDIR/snapshots/$snap" "$orig"
      echo "RESTORED $orig"
    elif [[ "$state" == "ABSENT" ]]; then
      rm -rf "$orig"
      echo "REMOVED  $orig"
    fi
  done < "$RDIR/rollback.stamp"
  systemctl daemon-reload
  echo "ROLLBACK_OK from $RDIR"
  exit 0
fi

# Live ARDA measured generation (NOT program_generation "gen15" in ring0-ready.authority.json).
LIVE_GENERATION="$(python3 -c 'import json,sys
try:
    d=json.load(open("/run/arda/ring0-restore.json"))
except Exception:
    sys.exit(0)
g=d.get("generation"); a=(d.get("active_generation") or {}).get("generation")
if isinstance(g,int) and not isinstance(g,bool) and g>0 and (a is None or a==g): print(g)
' 2>/dev/null || true)"
if [[ -z "$GENERATION" ]]; then
  if [[ -z "$LIVE_GENERATION" ]]; then
    echo "REFUSE: cannot detect live ARDA generation from /run/arda/ring0-restore.json; pass --generation N explicitly" >&2
    exit 1
  fi
  GENERATION="$LIVE_GENERATION"
  GEN_SOURCE="live /run/arda/ring0-restore.json"
else
  GEN_SOURCE="--generation"
  if [[ -n "$LIVE_GENERATION" && "$GENERATION" != "$LIVE_GENERATION" ]]; then
    echo "REFUSE: --generation $GENERATION != live ARDA generation $LIVE_GENERATION (/run/arda/ring0-restore.json)" >&2
    exit 1
  fi
fi
[[ "$GENERATION" =~ ^[0-9]+$ ]] || { echo "REFUSE: generation not an integer: $GENERATION" >&2; exit 1; }

mkdir -p "$LOGDIR/snapshots"
exec > >(tee -a "$LOGDIR/run.log") 2>&1

echo "=== gen16 FOEDUS/Sophia install ($MODE) | $(date -Is) | host=$(hostname) | boot=$(cat /proc/sys/kernel/random/boot_id) | uid=$EUID | generation=$GENERATION ($GEN_SOURCE) ==="
echo "LOGDIR=$LOGDIR"

# Pre-flight source verification
REQUIRED_SRCS=(
  "$SCRIPT_DIR/runtime/sophia-sentinel.c"
  "$SCRIPT_DIR/foedus_lifecycle.py"
  "$SCRIPT_DIR/foedus_evidence_archive.py"
  "$SCRIPT_DIR/foedus_grade_reader.py"
  "$SCRIPT_DIR/sophia-admit"
  "$SCRIPT_DIR/sophia-refresh"
  "$SCRIPT_DIR/sophia-retire"
  "$REPO_ROOT/gen15/foedus/foedus_rows.py"
  "$REPO_ROOT/gen15/foedus/sophia_foedus.py"
  "$REPO_ROOT/tests/FOEDUS-PROJECTION-R1/foedus_projection.py"
  "$REPO_ROOT/tests/FOEDUS-PROJECTION-R1/P1.2/foedus_sign.py"
  "$REPO_ROOT/tests/FOEDUS-PROJECTION-R1/P1.2/foedus_verify.py"
  "$REPO_ROOT/tests/FOEDUS-PROJECTION-R1/P1.3/foedus_kernel_abi.py"
  "$REPO_ROOT/tests/FOEDUS-PROJECTOR-R1/P2.1/foedus_journal.py"
  "$REPO_ROOT/tests/FOEDUS-PROJECTOR-R1/P2.1/foedus_projector_txn.py"
)
for f in "${REQUIRED_SRCS[@]}"; do
  [[ -f "$f" ]] || { echo "REFUSE: missing source file $f"; exit 1; }
  echo "OK src $f"
done
for u in "${UNITS[@]}"; do
  [[ -f "$SCRIPT_DIR/systemd/$u" ]] || { echo "REFUSE: missing unit $u"; exit 1; }
  echo "OK unit $SCRIPT_DIR/systemd/$u"
done

for tool in gcc fsverity python3 openssl systemctl; do
  command -v "$tool" >/dev/null || { echo "REFUSE: missing required tool $tool"; exit 1; }
  echo "OK tool $(command -v "$tool")"
done
[[ -x /usr/sbin/bpftool ]] && echo "OK tool /usr/sbin/bpftool" || echo "WARN /usr/sbin/bpftool not executable by uid=$EUID"
[[ -f "$GRADE_LIVE" ]] && echo "OK grade target $GRADE_LIVE" || echo "WARN grade target missing: $GRADE_LIVE"

# Compile-test sophia-sentinel.c in a temporary directory
BUILD_TMP="$(mktemp -d /tmp/sophia-sentinel-build-XXXXXX)"
trap 'rm -rf "$BUILD_TMP"' EXIT
gcc -O2 -Wall -Wextra -Werror -o "$BUILD_TMP/sophia-sentinel" "$SCRIPT_DIR/runtime/sophia-sentinel.c"
echo "OK compiled sophia-sentinel ($(sha256sum "$BUILD_TMP/sophia-sentinel" | awk '{print $1}'))"
PROBE_OUT="$("$BUILD_TMP/sophia-sentinel" --probe)"
echo "OK sentinel --probe: $PROBE_OUT"

# Python syntax compile check
python3 -m py_compile "$SCRIPT_DIR/foedus_lifecycle.py" "$SCRIPT_DIR/foedus_evidence_archive.py" "$SCRIPT_DIR/foedus_grade_reader.py"
echo "OK python compile check"

# Verify systemd unit directives (no Delegate=, NoNewPrivileges=yes, empty CapabilityBoundingSet=)
grep -q "^NoNewPrivileges=yes$" "$SCRIPT_DIR/systemd/arda-sophia.service"
grep -q "^CapabilityBoundingSet=$" "$SCRIPT_DIR/systemd/arda-sophia.service"
grep -q "^AmbientCapabilities=$" "$SCRIPT_DIR/systemd/arda-sophia.service"
if grep -q "^Delegate=" "$SCRIPT_DIR/systemd/arda-sophia.service"; then
  echo "REFUSE: arda-sophia.service must NOT set Delegate="
  exit 1
fi
echo "OK arda-sophia.service hardening directives verified"

# Verify valinor_os_grade_live.py hook patch preview
if [[ -f "$GRADE_LIVE" ]]; then
  python3 - "$GRADE_LIVE" "$SCRIPT_DIR/foedus_grade_reader.py" <<'PY'
import importlib.util, sys
from pathlib import Path
src = Path(sys.argv[1]).read_text(encoding="utf-8")
spec = importlib.util.spec_from_file_location("fgr", sys.argv[2])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
patched, changed = mod.patch_valinor_os_grade_live_text(src)
compile(patched, sys.argv[1], "exec")
print(f"OK valinor_os_grade_live hook preview: changed={changed} bytes={len(patched)}")
PY
fi

if [[ "$MODE" == "dry-run" ]]; then
  echo "DRY-RUN would (as root):"
  echo "  1. Snapshot paths into $LOGDIR/snapshots and write $LOGDIR/rollback.stamp"
  echo "  2. Create system user 'sophia' (if missing, nologin, no sudo)"
  echo "  3. Install $SOPHIA_BIN (0755 root:root) and run 'fsverity enable $SOPHIA_BIN'"
  echo "  4. Measure inode/dev/fs-verity SHA-256 and write $EXEC_MANIFEST (generation=$GENERATION)"
  echo "  5. Generate root-only Ed25519 FOEDUS authority key at $AUTH_KEY (0400 root:root, never printed) + $AUTH_PUB (if missing)"
  echo "  6. Install self-contained FOEDUS lifecycle runtime into $FOEDUS_LIB_DIR"
  echo "  7. Install $GRADE_READER_DST and patch $GRADE_LIVE with GEN16_FOEDUS_ENROLMENT_HOOK"
  echo "  8. Install systemd units (${UNITS[*]}) into $SYSTEMD_DIR, daemon-reload, enable --now arda-sophia.service and arda-sophia-foedus-refresh.timer"
  echo "  9. Verify arda-sophia.service active + enrolled; auto-rollback if verification fails"
  echo "DRY-RUN complete: no system files modified, no BPF maps touched, 0 spend."
  exit 0
fi

# ======================== APPLY (ROOT ONLY) ========================
need_root

# 1. Snapshot + rollback stamp
: > "$LOGDIR/rollback.stamp"
idx=0
for p in "${SNAPSHOT_PATHS[@]}"; do
  idx=$((idx + 1))
  if [[ -e "$p" ]]; then
    snap="item_${idx}_$(basename "$p")"
    cp -a "$p" "$LOGDIR/snapshots/$snap"
    printf 'PRESENT\t%s\t%s\n' "$p" "$snap" >> "$LOGDIR/rollback.stamp"
    echo "SNAP PRESENT $p -> $snap"
  else
    printf 'ABSENT\t%s\t-\n' "$p" >> "$LOGDIR/rollback.stamp"
    echo "SNAP ABSENT  $p"
  fi
done

dump_failure_diagnostics() {
  echo "=== FAILURE DIAGNOSTICS (before rollback) $(date -Is) ==="
  echo "--- systemctl status arda-sophia.service --no-pager"
  systemctl status arda-sophia.service --no-pager -l 2>&1 || true
  echo "--- journalctl -u arda-sophia.service -n 50 --no-pager"
  journalctl -u arda-sophia.service -n 50 --no-pager 2>&1 || true
  echo "--- systemctl status arda-sophia-foedus-refresh.timer --no-pager"
  systemctl status arda-sophia-foedus-refresh.timer --no-pager 2>&1 || true
  echo "--- sophia lifecycle receipts"
  ls -la "$FOEDUS_VAR_DIR" "$FOEDUS_VAR_DIR/events" "$FOEDUS_VAR_DIR/sophia/receipts" 2>&1 || true
  echo "=== END FAILURE DIAGNOSTICS ==="
}

auto_rollback() {
  dump_failure_diagnostics || true
  echo "ERROR: install failed; running automatic rollback from $LOGDIR" >&2
  bash "$0" --rollback "$LOGDIR" || true
  exit 1
}

# 2. Ensure dedicated system user 'sophia'
if ! id sophia >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "ARDA FOEDUS Principal 1 (Sophia)" sophia
  echo "CREATED system user sophia ($(id sophia))"
else
  SOPHIA_SHELL="$(getent passwd sophia | cut -d: -f7)"
  SOPHIA_UID="$(id -u sophia)"
  if (( SOPHIA_UID == 0 || SOPHIA_UID >= 1000 )) || [[ "$SOPHIA_SHELL" != */nologin && "$SOPHIA_SHELL" != */false ]]; then
    echo "REFUSE: existing user sophia is not a locked system user (uid=$SOPHIA_UID shell=$SOPHIA_SHELL)"
    exit 1
  fi
  if id -nG sophia | tr ' ' '\n' | grep -qxE 'sudo|adm|bpf|wheel'; then
    echo "REFUSE: existing user sophia is in a privileged group: $(id -nG sophia)"
    exit 1
  fi
  echo "OK existing system user sophia reused ($(id sophia) shell=$SOPHIA_SHELL)"
fi

# 3. Install sophia-sentinel + enable fs-verity (atomic swap to fresh inode so fsverity enable always succeeds)
install -d -m 0755 -o root -g root "$SOPHIA_BIN_DIR"
SOPHIA_STAGE="$SOPHIA_BIN.stage.$$"
install -m 0755 -o root -g root "$BUILD_TMP/sophia-sentinel" "$SOPHIA_STAGE"
fsverity enable "$SOPHIA_STAGE"
mv -f "$SOPHIA_STAGE" "$SOPHIA_BIN"
echo "OK installed and fs-verity-enabled $SOPHIA_BIN"

# 4. Measure inode, kernel dev, fs-verity digest -> /etc/arda/foedus/sophia-exec-manifest.json
install -d -m 0755 -o root -g root "$FOEDUS_ETC_DIR"
install -d -m 0750 -o root -g root "$FOEDUS_VAR_DIR" "$FOEDUS_VAR_DIR/events" "$FOEDUS_VAR_DIR/sophia"
install -d -m 0750 -o sophia -g sophia "$SOPHIA_STATE_DIR"

python3 - "$SOPHIA_BIN" "$EXEC_MANIFEST" "$GENERATION" "$REPO_ROOT/gen15/foedus" <<'PY'
import json, os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[4])
import foedus_rows as R
import sophia_foedus as S

bin_path = sys.argv[1]
out_path = Path(sys.argv[2])
gen = int(sys.argv[3])
st = os.stat(bin_path)
alg, digest = S.measure_verity(bin_path)
manifest = {
    "schema": S.MANIFEST_SCHEMA,
    "generation": gen,
    "principal": "sophia",
    "principal_id": 1,
    "files": [
        {
            "path": bin_path,
            "inode": st.st_ino,
            "dev": R.kernel_dev(st.st_dev),
            "verity_alg": alg,
            "verity_digest": digest.hex(),
        }
    ],
}
out_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
os.chmod(out_path, 0o644)
print(f"OK manifest {out_path} gen={gen} inode={st.st_ino} dev={R.kernel_dev(st.st_dev):#x} verity_alg={alg} digest={digest.hex()[:16]}...")
PY

# 5. Generate root-only Ed25519 production FOEDUS authority keypair (never printed)
if [[ ! -f "$AUTH_KEY" ]]; then
  umask 0377
  openssl genpkey -algorithm Ed25519 -out "$AUTH_KEY" >/dev/null 2>&1
  chown root:root "$AUTH_KEY"
  chmod 0400 "$AUTH_KEY"
  umask 0022
  openssl pkey -in "$AUTH_KEY" -pubout -out "$AUTH_PUB" >/dev/null 2>&1
  chown root:root "$AUTH_PUB"
  chmod 0644 "$AUTH_PUB"
  echo "CREATED production FOEDUS authority keypair (pub sha256=$(sha256sum "$AUTH_PUB" | awk '{print $1}'))"
else
  chmod 0400 "$AUTH_KEY"
  chown root:root "$AUTH_KEY"
  if [[ ! -f "$AUTH_PUB" ]]; then
    openssl pkey -in "$AUTH_KEY" -pubout -out "$AUTH_PUB" >/dev/null 2>&1
    chmod 0644 "$AUTH_PUB"
  fi
  if ! openssl pkey -in "$AUTH_KEY" -pubout 2>/dev/null | cmp -s - "$AUTH_PUB"; then
    echo "REFUSE: $AUTH_PUB does not match existing $AUTH_KEY (not regenerated; investigate)"
    auto_rollback
  fi
  echo "OK existing FOEDUS authority keypair preserved and pub matches key (pub sha256=$(sha256sum "$AUTH_PUB" | awk '{print $1}'))"
fi

# 6. Install self-contained FOEDUS lifecycle library & CLI wrappers under /usr/local/libexec/arda/foedus
install -d -m 0755 -o root -g root "$FOEDUS_LIB_DIR" "$FOEDUS_LIB_DIR/vendor_foedus"
install -m 0644 -o root -g root "$SCRIPT_DIR/foedus_lifecycle.py" "$FOEDUS_LIB_DIR/"
install -m 0644 -o root -g root "$SCRIPT_DIR/foedus_evidence_archive.py" "$FOEDUS_LIB_DIR/"
install -m 0644 -o root -g root "$SCRIPT_DIR/foedus_grade_reader.py" "$FOEDUS_LIB_DIR/"
for w in sophia-admit sophia-refresh sophia-retire; do
  install -m 0755 -o root -g root "$SCRIPT_DIR/$w" "$FOEDUS_LIB_DIR/$w"
done
for mod in   "$REPO_ROOT/gen15/foedus/foedus_rows.py"   "$REPO_ROOT/gen15/foedus/sophia_foedus.py"   "$REPO_ROOT/tests/FOEDUS-PROJECTION-R1/foedus_projection.py"   "$REPO_ROOT/tests/FOEDUS-PROJECTION-R1/P1.2/foedus_sign.py"   "$REPO_ROOT/tests/FOEDUS-PROJECTION-R1/P1.2/foedus_verify.py"   "$REPO_ROOT/tests/FOEDUS-PROJECTION-R1/P1.3/foedus_kernel_abi.py"   "$REPO_ROOT/tests/FOEDUS-PROJECTOR-R1/P2.1/foedus_journal.py"   "$REPO_ROOT/tests/FOEDUS-PROJECTOR-R1/P2.1/foedus_projector_txn.py"; do
  install -m 0644 -o root -g root "$mod" "$FOEDUS_LIB_DIR/vendor_foedus/"
done
echo "OK installed FOEDUS lifecycle runtime in $FOEDUS_LIB_DIR"

# 7. Install foedus_grade_reader.py and wire additive hook into valinor_os_grade_live.py
if [[ -f "$GRADE_LIVE" ]]; then
  install -m 0644 -o root -g root "$SCRIPT_DIR/foedus_grade_reader.py" "$GRADE_READER_DST"
  python3 - "$GRADE_LIVE" "$GRADE_READER_DST" <<'PY'
import importlib.util, os, sys
from pathlib import Path
target = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("fgr", sys.argv[2])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
src = target.read_text(encoding="utf-8")
patched, changed = mod.patch_valinor_os_grade_live_text(src)
compile(patched, str(target), "exec")
if changed:
    tmp = target.with_suffix(".py.tmp")
    tmp.write_text(patched, encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)
print(f"OK patched {target} changed={changed}")
PY
fi

# 8. Install systemd units, reload, enable & start
for u in "${UNITS[@]}"; do
  install -m 0644 -o root -g root "$SCRIPT_DIR/systemd/$u" "$SYSTEMD_DIR/$u"
done
systemctl daemon-reload

# Preflight: active_generation_map headroom (a full map makes admit fail with E2BIG).
AG_COUNT="$(/usr/sbin/bpftool -j map dump pinned /sys/fs/bpf/arda/active_generation_map 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))' 2>/dev/null || echo unknown)"
echo "active_generation_map entries=$AG_COUNT (max 1024)"
if [[ "$AG_COUNT" =~ ^[0-9]+$ ]] && (( AG_COUNT >= 1024 )); then
  echo "REFUSE: active_generation_map is full ($AG_COUNT/1024); a new Sophia row would fail with E2BIG (runbook (M))"
  auto_rollback
fi

# Preflight: run the installed sophia-admit exactly as installed (imports, key perms, signing,
# envelope verification) in dry-run against a synthetic dedicated cgroup id. No BPF writes.
if "$FOEDUS_LIB_DIR/sophia-admit" --dry-run --cgroup-id 424242 >"$LOGDIR/preflight-admit.out" 2>"$LOGDIR/preflight-admit.err"; then
  echo "OK preflight sophia-admit dry-run (installed layout)"
else
  echo "PREFLIGHT sophia-admit dry-run failed:"
  cat "$LOGDIR/preflight-admit.err" "$LOGDIR/preflight-admit.out"
  auto_rollback
fi

systemctl enable --now arda-sophia.service || auto_rollback
systemctl enable --now arda-sophia-foedus-refresh.timer || auto_rollback

# 9. Verify active + enrolled
sleep 1
systemctl is-active --quiet arda-sophia.service || auto_rollback
python3 "$FOEDUS_LIB_DIR/foedus_grade_reader.py" | tee "$LOGDIR/post-install-grade-reader.json"
python3 - "$LOGDIR/post-install-grade-reader.json" <<'PY' || auto_rollback
import json, sys
d = json.load(open(sys.argv[1]))
assert d["enrolled"] is True, f"not enrolled: {d}"
assert d["projection_valid"] is True, f"projection invalid: {d}"
assert d["service_active"] is True, f"service inactive: {d}"
print(f"INSTALL_VERIFY_OK cgroup_id={d['cgroup_id']} generation={d['generation']} expires_at={d['expires_at']}")
PY

chown -R "$OPERATOR:$OPERATOR" "$LOGDIR" 2>/dev/null || true
echo "INSTALL_FOEDUS_SOPHIA_OK logdir=$LOGDIR rollback_cmd='sudo bash $0 --rollback $LOGDIR'"
