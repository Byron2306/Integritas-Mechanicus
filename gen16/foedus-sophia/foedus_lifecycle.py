#!/usr/bin/env python3
"""ARDA gen16 FOEDUS Sophia (principal 1) lifecycle wrappers: admit, retire, refresh.

Wraps gen15/foedus/sophia_foedus.py + foedus_rows.py with:
  - Defense-in-depth cgroup & key-permission safety guards (refuses 0/1/3260/3303, ring0, user/session cgroups)
  - Fresh Ed25519 projection signing via the root-only production FOEDUS authority key
    (/etc/arda/foedus/authority.key, 0400 root:root, never printed) and pinned public key
    (/etc/arda/foedus/authority.pub.pem)
  - Structured JSON receipts under /var/lib/arda/foedus/
  - Clean --dry-run (never touches /sys/fs/bpf or /var/lib/arda/foedus/) and --apply (root only)
  - Strict <=1h projection TTL enforcement (runbook section S4)
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def _bootstrap_imports() -> None:
    """Locate foedus_rows, sophia_foedus, and FOEDUS P1.2/P1.3/P2.0/P2.1 modules
    whether running from the repo tree or installed under /usr/local/libexec/arda/foedus."""
    here = Path(__file__).resolve().parent
    candidates: List[Path] = [here, here / "vendor_foedus"]
    # Repo tree layout: gen16/foedus-sophia -> repo root is parents[1]
    if len(here.parents) >= 2:
        repo = here.parents[1]
        candidates.extend([
            repo / "gen15/foedus",
            repo / "tests/FOEDUS-PROJECTION-R1",
            repo / "tests/FOEDUS-PROJECTION-R1/P1.2",
            repo / "tests/FOEDUS-PROJECTION-R1/P1.3",
            repo / "tests/FOEDUS-PROJECTOR-R1/P2.0",
            repo / "tests/FOEDUS-PROJECTOR-R1/P2.1",
        ])
    for p in candidates:
        sp = str(p)
        if p.is_dir() and sp not in sys.path:
            sys.path.insert(0, sp)


_bootstrap_imports()

import foedus_rows as R  # noqa: E402
import foedus_evidence_archive as EA  # noqa: E402
import sophia_foedus as S  # noqa: E402
from foedus_projection import FOEDUS_SHA256, compile_projection  # noqa: E402
from foedus_sign import sign_payload  # noqa: E402

SCHEMA_LIFECYCLE_RECEIPT = "arda.foedus.sophia_lifecycle_receipt.v1"
DEFAULT_CGROUP_PATH = "/sys/fs/cgroup/arda.slice/arda-sophia.slice/arda-sophia.service"
DEFAULT_EXEC_MANIFEST = "/etc/arda/foedus/sophia-exec-manifest.json"
DEFAULT_AUTHORITY_KEY = "/etc/arda/foedus/authority.key"
DEFAULT_AUTHORITY_PUB = "/etc/arda/foedus/authority.pub.pem"
DEFAULT_STATE_DIR = "/var/lib/arda/foedus/sophia"
DEFAULT_RECEIPT_DIR = "/var/lib/arda/foedus"
DEFAULT_TTL_SECONDS = 3600
MAX_TTL_SECONDS = 3600
MIN_TTL_SECONDS = 60

# GEN17 rollout: Sophia projection effect profiles.
#   gen16 (default, live today): READ_PUBLIC + EXEC_TOOL (allow mask 0x41).
#   gen17: adds WRITE_OWN_MEMORY so the sentinel heartbeat write is allowed under gen17 lsm/file_open
#          enforcement (allow mask 0x45).
# The profile is chosen by the root-owned config file DEFAULT_EFFECTS_CONFIG (absent = gen16, so gen16
# behaviour is unchanged until the gen17 rollout writes it). Any malformed/unknown config refuses
# (fail closed). admit, refresh and the 30-minute refresh timer all use the same resolution.
DEFAULT_EFFECTS_CONFIG = "/etc/arda/foedus/sophia-effects.json"
EFFECTS_CONFIG_SCHEMA = "arda.foedus.sophia_effects.v1"
SOPHIA_EFFECT_PROFILES: Dict[str, List[str]] = {
    "gen16": ["READ_PUBLIC", "EXEC_TOOL"],
    "gen17": ["READ_PUBLIC", "WRITE_OWN_MEMORY", "EXEC_TOOL"],
}
SOPHIA_EFFECT_MASKS: Dict[str, int] = {"gen16": 0x41, "gen17": 0x45}


class LifecycleError(SystemExit):
    def __init__(self, reason: str):
        super().__init__(f"REFUSED: {reason}")
        self.reason = reason


def _canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _boot_id() -> str:
    p = Path("/proc/sys/kernel/random/boot_id")
    try:
        return p.read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def _utc_iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, obj: Dict[str, Any], mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def validate_authority_key(key_path: Path, pub_path: Path, *, apply: bool, qual_ok: bool) -> str:
    """Validate authority keypair permissions and refuse qualification key in production."""
    if not key_path.is_file():
        raise LifecycleError(f"authority_key_missing:{key_path}")
    if not pub_path.is_file():
        raise LifecycleError(f"authority_pub_missing:{pub_path}")
    # Refuse qualification-only public key outside dry-run + --qualification-key-ok
    S.load_pub(str(pub_path), dry_run=not apply, qual_ok=qual_ok)
    st = os.stat(key_path)
    if apply:
        if os.geteuid() != 0:
            raise LifecycleError("apply_requires_root")
        if st.st_uid != 0:
            raise LifecycleError("authority_key_not_owned_by_root")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise LifecycleError(f"authority_key_permissions_too_open:{oct(stat.S_IMODE(st.st_mode))}")
    return _file_sha256(pub_path)


def validate_ttl(ttl_seconds: int) -> int:
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise LifecycleError("ttl_not_integer")
    if ttl_seconds < MIN_TTL_SECONDS or ttl_seconds > MAX_TTL_SECONDS:
        raise LifecycleError(f"ttl_out_of_bounds:{ttl_seconds} (must be {MIN_TTL_SECONDS}..{MAX_TTL_SECONDS})")
    return ttl_seconds


RING0_RESTORE = "/run/arda/ring0-restore.json"


def detect_live_generation(path: str = RING0_RESTORE) -> Optional[int]:
    """Live ARDA measured generation from the root-written ring0 restore receipt (readable).

    NOTE: /run/arda/ring0-ready.authority.json `program_generation: gen15` is the BPF PROGRAM
    version, not the measured generation; the live measured generation on this boot is 16.
    Returns None when the receipt is absent/unreadable/malformed.
    """
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    g = d.get("generation")
    ag = (d.get("active_generation") or {}).get("generation") if isinstance(d.get("active_generation"), dict) else None
    if isinstance(g, bool) or not isinstance(g, int) or g <= 0:
        return None
    if ag is not None and ag != g:
        return None
    return g


def check_manifest_generation_live(gen: int, path: str = RING0_RESTORE) -> Optional[int]:
    live = detect_live_generation(path)
    if live is not None and live != gen:
        raise LifecycleError(f"manifest_generation_not_live:{gen}!=live:{live}")
    return live


def resolve_target_cgroup(
    cgroup_path: Optional[str],
    cgroup_id: Optional[int],
    *,
    cgroup_root: str,
    apply: bool,
    from_systemd: bool,
) -> Tuple[int, Optional[str], Optional[str]]:
    """Resolve and strictly validate the Sophia leaf cgroup."""
    chosen_path = cgroup_path
    if not chosen_path and from_systemd:
        # Derive from /proc/self/cgroup if running inside systemd ExecStartPre/ExecStopPost
        try:
            for line in Path("/proc/self/cgroup").read_text(encoding="utf-8").splitlines():
                if line.startswith("0::/"):
                    rel = line[4:].strip()
                    if rel:
                        chosen_path = os.path.join(cgroup_root, rel)
                        break
        except OSError:
            pass
    if not chosen_path and not cgroup_id:
        chosen_path = DEFAULT_CGROUP_PATH

    if chosen_path:
        try:
            cg, rel = R.check_cgroup_path(chosen_path, cgroup_id, root=cgroup_root, require_leaf=True)
        except R.RowError as exc:
            raise LifecycleError(str(exc))
        return cg, rel, chosen_path

    if apply:
        raise LifecycleError("apply_requires_cgroup_path")
    try:
        cg = R.check_cgroup_id(cgroup_id)
    except R.RowError as exc:
        raise LifecycleError(str(exc))
    return cg, None, None


def resolve_effects_profile(config_path: Optional[str] = None) -> Tuple[str, List[str], str]:
    """Return (profile, allow_effects, source). Absent config -> gen16. Malformed -> refuse."""
    path = Path(config_path or DEFAULT_EFFECTS_CONFIG)
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return "gen16", list(SOPHIA_EFFECT_PROFILES["gen16"]), "default_no_config"
    except OSError as exc:
        raise LifecycleError(f"effects_config_unreadable:{path}:{type(exc).__name__}")
    try:
        cfg = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise LifecycleError(f"effects_config_invalid_json:{path}")
    if not isinstance(cfg, dict) or cfg.get("schema") != EFFECTS_CONFIG_SCHEMA:
        raise LifecycleError(f"effects_config_schema:{path}")
    if set(cfg) - {"schema", "profile", "note"}:
        raise LifecycleError(f"effects_config_unknown_fields:{path}")
    profile = cfg.get("profile")
    if profile not in SOPHIA_EFFECT_PROFILES:
        raise LifecycleError(f"effects_config_unknown_profile:{profile!r}")
    return profile, list(SOPHIA_EFFECT_PROFILES[profile]), str(path)


def build_signed_envelope(
    *,
    cgroup_id: int,
    generation: int,
    manifest: Dict[str, Any],
    authority_key: Path,
    now_utc: dt.datetime,
    ttl_seconds: int,
    decision_id_prefix: str = "sophia",
    allow_effects: Optional[List[str]] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Compile and Ed25519-sign a fresh FOEDUS projection envelope for Sophia (principal 1)."""
    validate_ttl(ttl_seconds)
    issued = now_utc.astimezone(dt.timezone.utc)
    expires = issued + dt.timedelta(seconds=ttl_seconds)
    nonce = secrets.token_hex(16)
    manifest_sha = _canonical_sha256(manifest)
    files_sha = _canonical_sha256(manifest.get("files", []))
    decision = {
        "decision_id": f"{decision_id_prefix}-{cgroup_id}-g{generation}-{nonce[:8]}",
        "principal_id": R.PRINCIPAL_SOPHIA,
        "cgroup_id": cgroup_id,
        "generation": generation,
        "covenant_sha256": FOEDUS_SHA256,
        "policy_sha256": manifest_sha,
        "principal_exec_sha256": files_sha,
        "decision_nonce": nonce,
        "issued_at": _utc_iso(issued),
        "expires_at": _utc_iso(expires),
        "allow_effects": ["READ_PUBLIC", "EXEC_TOOL"] if allow_effects is None else list(allow_effects),
        "deny_effects": [],
        "article_allow": [1, 2],
        "article_deny": [],
        "mandos_valid": True,
        "authority_valid": True,
    }
    projection = compile_projection(decision)
    envelope = sign_payload(projection, str(authority_key))
    return envelope, decision


def _read_manifest_meta(manifest_path: Path) -> Tuple[Dict[str, Any], int]:
    if not manifest_path.is_file():
        raise LifecycleError(f"exec_manifest_missing:{manifest_path}")
    m = json.loads(manifest_path.read_text(encoding="utf-8"))
    if m.get("schema") != S.MANIFEST_SCHEMA:
        raise LifecycleError("exec_manifest_schema")
    gen = m.get("generation")
    try:
        gen = R.u64("generation", gen)
    except R.RowError as exc:
        raise LifecycleError(str(exc))
    return m, gen


def _write_lifecycle_receipt(
    receipt_dir: Path,
    payload: Dict[str, Any],
    *,
    apply: bool,
    receipt_out: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist a lifecycle receipt using AETERNITAS three-lifecycle separation.

    - Historical evidence: append canonical hash-chained entry to archive/segment-NNNNNN.jsonl
      (arda.foedus.evidence-segment.v1), avoiding unbounded per-event files in events/.
    - Operational authorization: update sophia-current.json in-place under flock so st_ino
      never changes across 30-minute refreshes (preventing BPF map orphan churn).
    """
    rec = dict(payload)
    rec["receipt_sha256"] = _canonical_sha256(rec)
    if apply:
        current = receipt_dir / "sophia-current.json"
        archive = EA.EvidenceArchive(receipt_dir / "archive", mode=0o640)
        archive.append(rec, ts_utc=rec.get("timestamp_utc"))
        EA.write_json_in_place(current, rec, mode=0o644)
    elif receipt_out:
        _atomic_write_json(Path(receipt_out), rec, mode=0o644)
    return rec


def _cgroup_id_alive(cg: int, cgroup_root: str) -> bool:
    for dirpath, dirnames, _ in os.walk(cgroup_root):
        for d in [dirpath] + [os.path.join(dirpath, x) for x in dirnames]:
            try:
                if os.stat(d).st_ino == cg:
                    return True
            except OSError:
                pass
    return False


def _retire_previous_dead_instance(args: argparse.Namespace, cg: int, *, cgroup_root: str) -> None:
    """Before admitting cgroup cg: if the last lifecycle receipt says a DIFFERENT Sophia cgroup is enrolled and
    that cgroup no longer exists, retire it now (receipt-driven, so only rows Sophia wrote; never ring0).
    Runs before any map write for cg, while execve in this cgroup is still allowed. This covers a previous
    instance whose retirement did not run (e.g. crash), so a restart never leaves the old rows behind."""
    current_path = Path(args.receipt_dir) / "sophia-current.json"
    if not current_path.is_file():
        return
    try:
        prev = json.loads(current_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    old = prev.get("cgroup_id")
    if prev.get("enrolled") is not True or not isinstance(old, int) or old == cg:
        return
    if old in R.FORBIDDEN_CGROUP_IDS:
        return
    rp = prev.get("sophia_receipt_path")
    if not rp or not Path(rp).is_file():
        return
    if _cgroup_id_alive(old, cgroup_root):
        return
    print(f"sophia-admit: previous Sophia cgroup {old} is dead but still recorded enrolled; retiring it first",
          file=sys.stderr)
    S.main(["retire", "--apply", "--state-dir", str(args.state_dir), "--receipt", str(rp)])


def run_admit(args: argparse.Namespace) -> Dict[str, Any]:
    apply = bool(args.apply)
    try:
        self_cg = Path("/proc/self/cgroup").read_text(encoding="utf-8").strip()
    except OSError:
        self_cg = "unreadable"
    print(f"sophia-admit start mode={'apply' if apply else 'dry-run'} from_systemd={bool(args.from_systemd)} "
          f"euid={os.geteuid()} self_cgroup={self_cg!r}", file=sys.stderr)
    now_utc = (
        dt.datetime.fromisoformat(args.now.replace("Z", "+00:00"))
        if args.now
        else dt.datetime.now(dt.timezone.utc)
    )
    pub_sha = validate_authority_key(
        Path(args.authority_key),
        Path(args.authority_pub),
        apply=apply,
        qual_ok=bool(args.qualification_key_ok),
    )
    cg, rel, chosen_path = resolve_target_cgroup(
        args.cgroup_path,
        args.cgroup_id,
        cgroup_root=args.cgroup_root,
        apply=apply,
        from_systemd=bool(args.from_systemd),
    )
    manifest_path = Path(args.exec_manifest)
    manifest, gen = _read_manifest_meta(manifest_path)
    if args.generation is not None and args.generation != gen:
        raise LifecycleError(f"generation_mismatch:{args.generation}!={gen}")
    check_manifest_generation_live(gen, getattr(args, "ring0_restore", RING0_RESTORE))
    ttl = validate_ttl(args.ttl_seconds)
    profile, effects, effects_src = resolve_effects_profile(getattr(args, "effects_config", None))
    print(f"sophia-admit effects_profile={profile} allow_effects={effects} source={effects_src}", file=sys.stderr)

    if apply:
        _retire_previous_dead_instance(args, cg, cgroup_root=args.cgroup_root)

    envelope, _decision = build_signed_envelope(
        cgroup_id=cg,
        generation=gen,
        manifest=manifest,
        authority_key=Path(args.authority_key),
        now_utc=now_utc,
        ttl_seconds=ttl,
        decision_id_prefix="sophia-admit",
        allow_effects=effects,
    )

    with tempfile.TemporaryDirectory(prefix="sophia-admit-") as td:
        env_file = Path(td) / "envelope.json"
        env_file.write_text(json.dumps(envelope, indent=1, sort_keys=True), encoding="utf-8")
        cli: List[str] = [
            "admit",
            "--apply" if apply else "--dry-run",
            "--state-dir", str(args.state_dir),
            "--cgroup-root", str(args.cgroup_root),
            "--generation", str(gen),
            "--exec-manifest", str(manifest_path),
            "--envelope", str(env_file),
            "--authority-pub", str(args.authority_pub),
        ]
        if chosen_path:
            cli += ["--cgroup-path", chosen_path]
        if args.cgroup_id is not None:
            cli += ["--cgroup-id", str(args.cgroup_id)]
        if not apply:
            if args.offline_manifest:
                cli.append("--offline-manifest")
            if args.now:
                cli += ["--now", args.now]
            if args.boottime_ns is not None:
                cli += ["--boottime-ns", str(args.boottime_ns)]
            if args.qualification_key_ok:
                cli.append("--qualification-key-ok")
            if args.assume_rows:
                cli += ["--assume-rows", str(args.assume_rows)]
        sophia_rec = S.main(cli)

    sophia_receipt_path = str(Path(args.state_dir) / "receipts" / f"sophia-{cg}-g{gen}.json")
    rec = _write_lifecycle_receipt(
        Path(args.receipt_dir),
        {
            "schema": SCHEMA_LIFECYCLE_RECEIPT,
            "action": "admit",
            "mode": "apply" if apply else "dry-run",
            "enrolled": True,
            "principal": "sophia",
            "principal_id": R.PRINCIPAL_SOPHIA,
            "boot_id": _boot_id(),
            "timestamp_utc": _utc_iso(now_utc),
            "cgroup_id": cg,
            "cgroup_path": rel or chosen_path,
            "generation": gen,
            "ttl_seconds": ttl,
            "issued_at": _utc_iso(now_utc),
            "expires_at": sophia_rec["expires_at"],
            "expires_boottime_ns": sophia_rec["expires_boottime_ns"],
            "authority_pub_sha256": pub_sha,
            "exec_manifest_sha256": sophia_rec["exec_manifest_sha256"],
            "decision_sha256": sophia_rec["decision_sha256"],
            "projection_sha256": sophia_rec["projection_sha256"],
            "txid": sophia_rec["txid"],
            "sophia_receipt_path": sophia_receipt_path,
            "sophia_receipt_sha256": sophia_rec["receipt_sha256"],
            "effects_profile": profile,
            "allow_effects": effects,
        },
        apply=apply,
        receipt_out=args.receipt_out,
    )
    print(f"SOPHIA_ADMIT_OK mode={rec['mode']} cgroup_id={cg} generation={gen} expires_at={rec['expires_at']}")
    return rec


def run_refresh(args: argparse.Namespace) -> Dict[str, Any]:
    apply = bool(args.apply)
    now_utc = (
        dt.datetime.fromisoformat(args.now.replace("Z", "+00:00"))
        if args.now
        else dt.datetime.now(dt.timezone.utc)
    )
    pub_sha = validate_authority_key(
        Path(args.authority_key),
        Path(args.authority_pub),
        apply=apply,
        qual_ok=bool(args.qualification_key_ok),
    )
    cg, rel, chosen_path = resolve_target_cgroup(
        args.cgroup_path,
        args.cgroup_id,
        cgroup_root=args.cgroup_root,
        apply=apply,
        from_systemd=bool(args.from_systemd),
    )
    manifest_path = Path(args.exec_manifest)
    manifest, gen = _read_manifest_meta(manifest_path)
    if args.generation is not None and args.generation != gen:
        raise LifecycleError(f"generation_mismatch:{args.generation}!={gen}")
    check_manifest_generation_live(gen, getattr(args, "ring0_restore", RING0_RESTORE))
    ttl = validate_ttl(args.ttl_seconds)
    profile, effects, effects_src = resolve_effects_profile(getattr(args, "effects_config", None))
    print(f"sophia-refresh effects_profile={profile} allow_effects={effects} source={effects_src}", file=sys.stderr)

    # Check current receipt if present: refuse silently refreshing a mismatched cgroup
    current_path = Path(args.receipt_dir) / "sophia-current.json"
    prev: Dict[str, Any] = {}
    if current_path.is_file():
        prev = json.loads(current_path.read_text(encoding="utf-8"))
        if prev.get("enrolled") is True and prev.get("cgroup_id") not in (None, cg):
            raise LifecycleError(f"refresh_cgroup_mismatch:receipt={prev.get('cgroup_id')}!=live={cg}")

    envelope, _decision = build_signed_envelope(
        cgroup_id=cg,
        generation=gen,
        manifest=manifest,
        authority_key=Path(args.authority_key),
        now_utc=now_utc,
        ttl_seconds=ttl,
        decision_id_prefix="sophia-refresh",
        allow_effects=effects,
    )

    with tempfile.TemporaryDirectory(prefix="sophia-refresh-") as td:
        env_file = Path(td) / "envelope.json"
        env_file.write_text(json.dumps(envelope, indent=1, sort_keys=True), encoding="utf-8")
        cli: List[str] = [
            "project",
            "--apply" if apply else "--dry-run",
            "--state-dir", str(args.state_dir),
            "--cgroup-root", str(args.cgroup_root),
            "--generation", str(gen),
            "--envelope", str(env_file),
            "--authority-pub", str(args.authority_pub),
        ]
        if chosen_path:
            cli += ["--cgroup-path", chosen_path]
        if args.cgroup_id is not None:
            cli += ["--cgroup-id", str(args.cgroup_id)]
        if not apply:
            if args.now:
                cli += ["--now", args.now]
            if args.boottime_ns is not None:
                cli += ["--boottime-ns", str(args.boottime_ns)]
            if args.qualification_key_ok:
                cli.append("--qualification-key-ok")
            if args.assume_rows:
                cli += ["--assume-rows", str(args.assume_rows)]
        txn = S.main(cli)

    rec = _write_lifecycle_receipt(
        Path(args.receipt_dir),
        {
            "schema": SCHEMA_LIFECYCLE_RECEIPT,
            "action": "refresh",
            "mode": "apply" if apply else "dry-run",
            "enrolled": True,
            "principal": "sophia",
            "principal_id": R.PRINCIPAL_SOPHIA,
            "boot_id": _boot_id(),
            "timestamp_utc": _utc_iso(now_utc),
            "last_refreshed_at": _utc_iso(now_utc),
            "cgroup_id": cg,
            "cgroup_path": rel or chosen_path,
            "generation": gen,
            "ttl_seconds": ttl,
            "issued_at": _utc_iso(now_utc),
            "expires_at": envelope["payload"]["expires_at"],
            "expires_boottime_ns": prev.get("expires_boottime_ns"),
            "authority_pub_sha256": pub_sha,
            "exec_manifest_sha256": _canonical_sha256(manifest),
            "decision_sha256": envelope["payload"]["decision_sha256"],
            "projection_sha256": envelope["payload"]["projection_sha256"],
            "txid": txn["txid"],
            "effects_profile": profile,
            "allow_effects": effects,
            "sophia_receipt_path": prev.get(
                "sophia_receipt_path",
                str(Path(args.state_dir) / "receipts" / f"sophia-{cg}-g{gen}.json"),
            ),
        },
        apply=apply,
        receipt_out=args.receipt_out,
    )
    print(f"SOPHIA_REFRESH_OK mode={rec['mode']} cgroup_id={cg} generation={gen} expires_at={rec['expires_at']}")
    return rec


def run_retire(args: argparse.Namespace) -> Dict[str, Any]:
    apply = bool(args.apply)
    now_utc = (
        dt.datetime.fromisoformat(args.now.replace("Z", "+00:00"))
        if args.now
        else dt.datetime.now(dt.timezone.utc)
    )
    current_path = Path(args.receipt_dir) / "sophia-current.json"
    receipt_path: Optional[Path] = Path(args.receipt) if args.receipt else None
    prev: Dict[str, Any] = {}
    if current_path.is_file():
        prev = json.loads(current_path.read_text(encoding="utf-8"))
        if receipt_path is None and prev.get("sophia_receipt_path"):
            receipt_path = Path(prev["sophia_receipt_path"])

    if receipt_path is None or not receipt_path.is_file():
        # Idempotent no-op when ExecStopPost runs after an already-retired or failed-before-admit start
        rec = _write_lifecycle_receipt(
            Path(args.receipt_dir),
            {
                "schema": SCHEMA_LIFECYCLE_RECEIPT,
                "action": "retire",
                "mode": "apply" if apply else "dry-run",
                "enrolled": False,
                "status": "noop_no_active_receipt",
                "principal": "sophia",
                "principal_id": R.PRINCIPAL_SOPHIA,
                "boot_id": _boot_id(),
                "timestamp_utc": _utc_iso(now_utc),
                "cgroup_id": prev.get("cgroup_id"),
                "cgroup_path": prev.get("cgroup_path"),
                "generation": prev.get("generation"),
            },
            apply=apply,
            receipt_out=args.receipt_out,
        )
        print(f"SOPHIA_RETIRE_NOOP mode={rec['mode']} reason=no_active_receipt")
        return rec

    rec_data = json.loads(receipt_path.read_text(encoding="utf-8"))
    cg = rec_data.get("cgroup_id")
    try:
        R.check_cgroup_id(cg)
    except R.RowError as exc:
        raise LifecycleError(str(exc))

    cli: List[str] = [
        "retire",
        "--apply" if apply else "--dry-run",
        "--state-dir", str(args.state_dir),
        "--receipt", str(receipt_path),
    ]
    if not apply:
        if args.now:
            cli += ["--now", args.now]
        if args.boottime_ns is not None:
            cli += ["--boottime-ns", str(args.boottime_ns)]
        if args.assume_rows:
            cli += ["--assume-rows", str(args.assume_rows)]

    report = S.main(cli)
    rec = _write_lifecycle_receipt(
        Path(args.receipt_dir),
        {
            "schema": SCHEMA_LIFECYCLE_RECEIPT,
            "action": "retire",
            "mode": "apply" if apply else "dry-run",
            "enrolled": False,
            "status": "retired",
            "principal": "sophia",
            "principal_id": R.PRINCIPAL_SOPHIA,
            "boot_id": _boot_id(),
            "timestamp_utc": _utc_iso(now_utc),
            "retired_at": _utc_iso(now_utc),
            "cgroup_id": cg,
            "cgroup_path": rec_data.get("cgroup_path"),
            "generation": rec_data.get("generation"),
            "sophia_receipt_path": str(receipt_path),
            "retire_report": report,
        },
        apply=apply,
        receipt_out=args.receipt_out,
    )
    print(f"SOPHIA_RETIRE_OK mode={rec['mode']} cgroup_id={cg} generation={rec_data.get('generation')}")
    return rec


def build_parser(default_cmd: Optional[str] = None) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="ARDA gen16 FOEDUS Sophia lifecycle wrapper")
    sub = ap.add_subparsers(dest="cmd", required=default_cmd is None)
    for name in ("admit", "refresh", "retire"):
        s = sub.add_parser(name)
        s.add_argument("--dry-run", action="store_true")
        s.add_argument("--apply", action="store_true")
        s.add_argument("--from-systemd", action="store_true")
        s.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
        s.add_argument("--receipt-dir", default=DEFAULT_RECEIPT_DIR)
        s.add_argument("--receipt-out", help="dry-run only: write lifecycle receipt JSON here")
        s.add_argument("--cgroup-root", default=R.CGROUP_ROOT)
        s.add_argument("--cgroup-path")
        s.add_argument("--cgroup-id", type=int)
        s.add_argument("--now", help="dry-run only: UTC ISO timestamp")
        s.add_argument("--boottime-ns", type=int, help="dry-run only: CLOCK_BOOTTIME ns")
        s.add_argument("--assume-rows", help="dry-run only: seed rows JSON")
        if name in ("admit", "refresh"):
            s.add_argument("--exec-manifest", default=DEFAULT_EXEC_MANIFEST)
            s.add_argument("--generation", type=int)
            s.add_argument("--ring0-restore", default=RING0_RESTORE, help="live generation receipt")
            s.add_argument("--authority-key", default=DEFAULT_AUTHORITY_KEY)
            s.add_argument("--authority-pub", default=DEFAULT_AUTHORITY_PUB)
            s.add_argument("--ttl-seconds", type=int, default=DEFAULT_TTL_SECONDS)
            s.add_argument("--effects-config", default=DEFAULT_EFFECTS_CONFIG,
                           help="Sophia effects profile config (absent = gen16: READ_PUBLIC + EXEC_TOOL)")
            s.add_argument("--qualification-key-ok", action="store_true")
        if name == "admit":
            s.add_argument("--offline-manifest", action="store_true")
        if name == "retire":
            s.add_argument("--receipt", help="explicit sophia admit receipt path")
    return ap


def main(argv: Optional[List[str]] = None, *, default_cmd: Optional[str] = None) -> Dict[str, Any]:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if default_cmd and (not raw_argv or raw_argv[0] not in ("admit", "refresh", "retire")):
        raw_argv = [default_cmd] + raw_argv
    ap = build_parser()
    args = ap.parse_args(raw_argv)
    if bool(args.dry_run) == bool(args.apply):
        raise LifecycleError("choose_exactly_one_of_dry_run_or_apply")
    if args.apply and (args.now or args.boottime_ns is not None or args.assume_rows or args.receipt_out):
        raise LifecycleError("dry_run_flags_forbidden_with_apply")
    handlers = {"admit": run_admit, "refresh": run_refresh, "retire": run_retire}
    try:
        return handlers[args.cmd](args)
    except (LifecycleError, S.Refused):
        raise
    except SystemExit:
        raise
    except BaseException as exc:  # make the journal show the exact cause
        import traceback
        traceback.print_exc()
        print(f"SOPHIA_{args.cmd.upper()}_FAILED {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
