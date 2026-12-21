#!/usr/bin/env python3
"""CUSTODIA CREDENTIALIUM — ARDA Gen18 System Credential Isolation Module.

Enforces system-owned credential custody for ARDA quorum witnesses (e.g.
Hugging Face cloud-hf witness bearer token), remediating INCIDENTIA I
(20 Dec 2026: 5 consecutive collection failures when personal cache
~/.cache/huggingface/token was missing; single-witness fallback refused).

Invariants (fail-closed):
1. System-owned credential root (/etc/arda/credentials in prod; parameterized
   in offline qualification): must be an existing, non-symlink directory with
   exact mode 0700 and owner == expected_uid.
2. Credential files: must reside strictly inside credential_root (no path
   traversal, no symlink in any component), be a regular file, exact mode
   0600, and owner == expected_uid.
3. Personal-cache refusal: ~/.cache/huggingface/token (and any /.cache/ or
   /home/*/.cache/ or /root/.cache/ path) is unconditionally refused and NEVER
   read or accepted as a fallback, even if present on disk or in env.
4. Token freshness & revocation: rejects empty/malformed tokens, revoked
   SHA-256 hashes, and tokens older than max_age_s when configured.
5. Atomic rotation & rollback: mkstemp + fchmod(0600) + fsync + os.replace +
   directory fsync, with rollback-safe 0600 backup stamp and structured audit
   event (never logging or exposing raw secret bytes).
6. Quorum credential gate: fails closed when any required witness credential
   is missing or invalid; NEVER downgrades 2-of-2 quorum to 1-of-2.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Collection, Dict, List, Optional, Sequence, Tuple

SCHEMA_CREDENTIAL_AUDIT = "arda.custodia.credentialium.audit.v1"
SCHEMA_CREDENTIAL_STATE = "arda.custodia.credentialium.state.v1"
DEFAULT_CREDENTIAL_ROOT = Path("/etc/arda/credentials")
REQUIRED_DIR_MODE = 0o700
REQUIRED_FILE_MODE = 0o600
DEFAULT_MIN_TOKEN_LEN = 16
VALID_CREDENTIAL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

FORBIDDEN_PERSONAL_FRAGMENTS = (
    "/.cache/huggingface",
    "/.cache/",
    "/.huggingface/",
)


class CredentialCustodyError(ValueError):
    """Fail-closed custody violation with machine-readable reason code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        msg = f"{code}:{detail}" if detail else code
        super().__init__(msg)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fsync_dir(dir_path: Path) -> None:
    fd = os.open(str(dir_path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def is_forbidden_personal_cache_path(path: Path | str) -> bool:
    """Return True if path points to a personal cache location (e.g. ~/.cache/huggingface/token)."""
    raw = str(path)
    norm = os.path.normpath(raw).replace("\\", "/")
    if raw.startswith("~"):
        return True
    for frag in FORBIDDEN_PERSONAL_FRAGMENTS:
        if frag in norm:
            return True
    if norm.startswith("/home/") and "/.cache" in norm:
        return True
    if norm.startswith("/root/.cache"):
        return True
    return False


@dataclass(frozen=True)
class VerifiedCredential:
    """Verified credential handle; repr/audit never expose raw secret value."""

    name: str
    path: str
    sha256: str
    sha256_prefix: str
    mode_octal: str
    uid: int
    mtime_epoch: float
    age_s: float
    _secret_value: str = field(repr=False)

    def secret_value(self) -> str:
        """Return secret value for in-memory HTTP auth header use only."""
        return self._secret_value

    def to_audit_metadata(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "token_sha256_prefix": self.sha256_prefix,
            "mode": self.mode_octal,
            "uid": self.uid,
            "age_s": round(self.age_s, 3),
        }


@dataclass(frozen=True)
class RotationReceipt:
    schema: str
    ts_utc: str
    action: str
    name: str
    target_path: str
    previous_sha256_prefix: Optional[str]
    new_sha256_prefix: str
    backup_path: Optional[str]
    rolled_back: bool = False

    @staticmethod
    def _public_path(value: Optional[str], name: str) -> Optional[str]:
        """Record credential-root-relative paths in audit receipts, never host-absolute paths."""
        if value is None:
            return None
        parts = Path(value).parts
        if ".backups" in parts:
            return ".backups/" + Path(value).name
        return name

    def to_audit_event(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "ts_utc": self.ts_utc,
            "action": self.action,
            "name": self.name,
            "target_path": self._public_path(self.target_path, self.name),
            "previous_sha256_prefix": self.previous_sha256_prefix,
            "new_sha256_prefix": self.new_sha256_prefix,
            "backup_path": self._public_path(self.backup_path, self.name),
            "rolled_back": self.rolled_back,
        }


class CustodiaCredentialium:
    """System-owned credential custody enforcer for ARDA Gen18."""

    def __init__(
        self,
        credential_root: Path | str = DEFAULT_CREDENTIAL_ROOT,
        *,
        expected_uid: int = 0,
        backup_dir: Optional[Path | str] = None,
        min_token_len: int = DEFAULT_MIN_TOKEN_LEN,
    ) -> None:
        self.credential_root = Path(credential_root)
        self.expected_uid = int(expected_uid)
        self.backup_dir = Path(backup_dir) if backup_dir is not None else (self.credential_root / ".backups")
        self.min_token_len = int(min_token_len)

    def _validate_name(self, name: str) -> str:
        if not isinstance(name, str) or not VALID_CREDENTIAL_NAME_RE.match(name):
            raise CredentialCustodyError("invalid_credential_name", repr(name))
        if "/" in name or "\\" in name or name in (".", ".."):
            raise CredentialCustodyError("path_traversal_refused", repr(name))
        return name

    def validate_root(self) -> os.stat_result:
        if is_forbidden_personal_cache_path(self.credential_root):
            raise CredentialCustodyError("personal_cache_forbidden", str(self.credential_root))
        try:
            st = os.lstat(self.credential_root)
        except FileNotFoundError as exc:
            raise CredentialCustodyError("credential_root_missing", str(self.credential_root)) from exc
        if stat.S_ISLNK(st.st_mode):
            raise CredentialCustodyError("credential_root_symlink_refused", str(self.credential_root))
        if not stat.S_ISDIR(st.st_mode):
            raise CredentialCustodyError("credential_root_not_directory", str(self.credential_root))
        mode = stat.S_IMODE(st.st_mode)
        if mode != REQUIRED_DIR_MODE:
            raise CredentialCustodyError("insecure_dir_mode", f"{oct(mode)}!={oct(REQUIRED_DIR_MODE)}")
        if st.st_uid != self.expected_uid:
            raise CredentialCustodyError("invalid_dir_owner", f"uid={st.st_uid}!=expected={self.expected_uid}")
        return st

    def _validate_token_bytes(self, raw_text: str) -> str:
        if "\x00" in raw_text:
            raise CredentialCustodyError("malformed_token", "nul_byte")
        token = raw_text.strip()
        if "\n" in token or "\r" in token:
            raise CredentialCustodyError("malformed_token", "multiline")
        if len(token) < self.min_token_len:
            raise CredentialCustodyError("malformed_token", f"len={len(token)}<{self.min_token_len}")
        return token

    def load_credential(
        self,
        name: str,
        *,
        revoked_sha256s: Collection[str] = (),
        max_age_s: Optional[float] = None,
        now_epoch: Optional[float] = None,
        explicit_path: Optional[Path | str] = None,
    ) -> VerifiedCredential:
        """Load and verify a system-owned credential. Never falls back to personal cache."""
        if explicit_path is not None:
            if is_forbidden_personal_cache_path(explicit_path):
                raise CredentialCustodyError("personal_cache_forbidden", str(explicit_path))
            try:
                rel = Path(explicit_path).resolve(strict=False).relative_to(self.credential_root.resolve(strict=False))
            except ValueError as exc:
                raise CredentialCustodyError("path_outside_credential_root", str(explicit_path)) from exc
            if len(rel.parts) != 1:
                raise CredentialCustodyError("path_outside_credential_root", str(explicit_path))

        safe_name = self._validate_name(name)
        self.validate_root()

        target = self.credential_root / safe_name
        if is_forbidden_personal_cache_path(target):
            raise CredentialCustodyError("personal_cache_forbidden", str(target))

        try:
            st = os.lstat(target)
        except FileNotFoundError as exc:
            raise CredentialCustodyError("credential_missing", safe_name) from exc

        if stat.S_ISLNK(st.st_mode):
            link_dest = os.readlink(target)
            if is_forbidden_personal_cache_path(link_dest):
                raise CredentialCustodyError("symlink_to_personal_cache_refused", safe_name)
            raise CredentialCustodyError("symlink_refused", safe_name)

        if not stat.S_ISREG(st.st_mode):
            raise CredentialCustodyError("not_regular_file", safe_name)

        mode = stat.S_IMODE(st.st_mode)
        if mode != REQUIRED_FILE_MODE:
            raise CredentialCustodyError("insecure_file_mode", f"{oct(mode)}!={oct(REQUIRED_FILE_MODE)}")

        if st.st_uid != self.expected_uid:
            raise CredentialCustodyError("invalid_file_owner", f"uid={st.st_uid}!=expected={self.expected_uid}")

        # Open with O_NOFOLLOW to prevent TOCTOU symlink swap between lstat and open.
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or stat.S_IMODE(fst.st_mode) != REQUIRED_FILE_MODE:
                raise CredentialCustodyError("toctou_mode_violation", safe_name)
            if fst.st_uid != self.expected_uid:
                raise CredentialCustodyError("toctou_owner_violation", safe_name)
            raw_bytes = os.read(fd, 16384)
        finally:
            os.close(fd)

        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CredentialCustodyError("malformed_token", "invalid_utf8") from exc

        token = self._validate_token_bytes(raw_text)
        digest = _sha256_hex(token.encode("utf-8"))

        revoked_set = {str(h).lower() for h in revoked_sha256s}
        if digest in revoked_set:
            raise CredentialCustodyError("credential_revoked", f"{safe_name}:{digest[:12]}")

        now = time.time() if now_epoch is None else float(now_epoch)
        age_s = max(0.0, now - float(fst.st_mtime))
        if max_age_s is not None and age_s > float(max_age_s):
            raise CredentialCustodyError("credential_stale", f"age={age_s:.1f}s>max={float(max_age_s):.1f}s")

        return VerifiedCredential(
            name=safe_name,
            path=str(target),
            sha256=digest,
            sha256_prefix=digest[:12],
            mode_octal=oct(mode),
            uid=fst.st_uid,
            mtime_epoch=float(fst.st_mtime),
            age_s=age_s,
            _secret_value=token,
        )

    def _atomic_write_0600(self, target_dir: Path, target_path: Path, payload: bytes) -> None:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target_path.name}.tmp.", dir=str(target_dir))
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, REQUIRED_FILE_MODE)
            os.write(fd, payload)
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(str(tmp_path), str(target_path))
            _fsync_dir(target_dir)
        except Exception:
            if fd >= 0:
                os.close(fd)
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def rotate_credential(
        self,
        name: str,
        new_token: str,
        *,
        ts_utc: Optional[str] = None,
    ) -> RotationReceipt:
        """Atomically rotate a credential with 0600 mode, fsync, rollback-safe backup, and audit receipt."""
        safe_name = self._validate_name(name)
        self.validate_root()
        clean_token = self._validate_token_bytes(new_token)
        new_bytes = (clean_token + "\n").encode("utf-8")
        new_sha = _sha256_hex(clean_token.encode("utf-8"))
        stamp = ts_utc or _utc_now_iso()

        target = self.credential_root / safe_name
        prev_sha_prefix: Optional[str] = None
        backup_path: Optional[Path] = None

        if os.path.lexists(target):
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode):
                raise CredentialCustodyError("symlink_refused_on_rotate", safe_name)
            if stat.S_ISREG(st.st_mode):
                prev_raw = target.read_bytes()
                prev_clean = prev_raw.decode("utf-8", errors="replace").strip()
                prev_sha = _sha256_hex(prev_clean.encode("utf-8"))
                prev_sha_prefix = prev_sha[:12]
                if not self.backup_dir.exists():
                    self.backup_dir.mkdir(mode=REQUIRED_DIR_MODE, parents=True, exist_ok=True)
                    os.chmod(self.backup_dir, REQUIRED_DIR_MODE)
                safe_stamp = stamp.replace(":", "").replace("-", "")
                backup_path = self.backup_dir / f"{safe_name}.bak.{safe_stamp}.{prev_sha_prefix}"
                self._atomic_write_0600(self.backup_dir, backup_path, prev_raw)

        self._atomic_write_0600(self.credential_root, target, new_bytes)

        return RotationReceipt(
            schema=SCHEMA_CREDENTIAL_AUDIT,
            ts_utc=stamp,
            action="rotate",
            name=safe_name,
            target_path=str(target),
            previous_sha256_prefix=prev_sha_prefix,
            new_sha256_prefix=new_sha[:12],
            backup_path=str(backup_path) if backup_path is not None else None,
            rolled_back=False,
        )

    def rollback_credential(
        self,
        receipt: RotationReceipt,
        *,
        ts_utc: Optional[str] = None,
    ) -> RotationReceipt:
        """Atomically restore the previous credential from a rotation receipt's backup stamp."""
        if not receipt.backup_path:
            raise CredentialCustodyError("no_backup_for_rollback", receipt.name)
        bpath = Path(receipt.backup_path)
        if not bpath.exists():
            raise CredentialCustodyError("backup_missing", str(bpath))
        st = os.lstat(bpath)
        if stat.S_ISLNK(st.st_mode) or stat.S_IMODE(st.st_mode) != REQUIRED_FILE_MODE:
            raise CredentialCustodyError("backup_custody_invalid", str(bpath))
        raw = bpath.read_bytes()
        clean = self._validate_token_bytes(raw.decode("utf-8"))
        restored_sha = _sha256_hex(clean.encode("utf-8"))
        target = self.credential_root / self._validate_name(receipt.name)
        self._atomic_write_0600(self.credential_root, target, raw)
        return RotationReceipt(
            schema=SCHEMA_CREDENTIAL_AUDIT,
            ts_utc=ts_utc or _utc_now_iso(),
            action="rollback",
            name=receipt.name,
            target_path=str(target),
            previous_sha256_prefix=receipt.new_sha256_prefix,
            new_sha256_prefix=restored_sha[:12],
            backup_path=receipt.backup_path,
            rolled_back=True,
        )

    def evaluate_witness_quorum_credentials(
        self,
        witness_specs: Sequence[Tuple[str, Optional[str]]],
        *,
        min_distinct_domains: int = 2,
        revoked_sha256s: Collection[str] = (),
        max_age_s: Optional[float] = None,
        now_epoch: Optional[float] = None,
        attempted_personal_fallback: Optional[Path | str] = None,
    ) -> Dict[str, Any]:
        """Evaluate credential custody across all quorum witnesses.

        witness_specs: sequence of (domain_name, credential_file_name_or_None).
          - None means a witness domain that does not require a bearer token (e.g. local-acer Ed25519).
          - Non-None means a witness domain requiring a verified system credential (e.g. cloud-hf).

        Fails closed: NEVER downgrades 2-of-2 quorum to 1-of-2 on missing/invalid credential.
        """
        reasons: List[str] = []
        witness_results: Dict[str, Dict[str, Any]] = {}
        green_domains: List[str] = []

        if attempted_personal_fallback is not None:
            if is_forbidden_personal_cache_path(attempted_personal_fallback):
                reasons.append(f"personal_cache_forbidden:{attempted_personal_fallback}")
            else:
                reasons.append(f"external_fallback_forbidden:{attempted_personal_fallback}")

        for domain, cred_name in witness_specs:
            if cred_name is None:
                witness_results[domain] = {"ok": True, "auth_kind": "host_ed25519_mtls"}
                green_domains.append(domain)
                continue
            try:
                verified = self.load_credential(
                    cred_name,
                    revoked_sha256s=revoked_sha256s,
                    max_age_s=max_age_s,
                    now_epoch=now_epoch,
                )
                witness_results[domain] = {
                    "ok": True,
                    "auth_kind": "custodia_system_token",
                    "metadata": verified.to_audit_metadata(),
                }
                green_domains.append(domain)
            except CredentialCustodyError as exc:
                witness_results[domain] = {
                    "ok": False,
                    "auth_kind": "custodia_system_token",
                    "error_code": exc.code,
                    "error_detail": exc.detail,
                }
                reasons.append(f"witness_{domain}:{exc.code}")

        unique_green = sorted(set(green_domains))
        degraded_single_witness_refused = len(unique_green) < min_distinct_domains
        if degraded_single_witness_refused:
            reasons.append(f"single_witness_degraded_refused:{len(unique_green)}<{min_distinct_domains}")

        custodia_ok = len(reasons) == 0
        return {
            "schema": SCHEMA_CREDENTIAL_STATE,
            "custodia_ok": custodia_ok,
            "admitted": custodia_ok,
            "green_domains": unique_green,
            "green_count": len(unique_green),
            "min_distinct_domains": min_distinct_domains,
            "degraded_single_witness_refused": degraded_single_witness_refused,
            "witnesses": witness_results,
            "reasons": reasons,
        }
