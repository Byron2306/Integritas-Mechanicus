"""SPIFFE/SPIRE workload identity for Arda (SPIRE mechanism, Arda-shaped).

Borrowed mechanisms (spiffe/spire):
  * Node attestation proves the machine; workload attestation proves the
    calling process. SPIRE's unix workload attestor yields selectors
    ``unix:uid``, ``unix:user``, ``unix:path``, ``unix:sha256`` and the
    systemd attestor yields ``systemd:id`` / ``systemd:fragment_path``.
  * Registration entries map selectors -> SPIFFE ID (+ DNS names, TTL).
  * Workloads receive short-lived X.509-SVIDs whose SAN URI carries the
    SPIFFE ID; relying parties validate expiry + chain against the trust
    bundle. Arda previously minted SPIFFE-looking *strings* with no key
    material behind them (``identity.py: generate_spiffe_id``).

This module provides the pure, testable core: SVID parsing/validation,
/proc-based workload selector derivation mirroring the SPIRE unix/systemd
attestors, and registration-entry matching. The SPIRE Agent (gRPC
Workload API over a unix socket) can be pointed at Arda services to
fetch the actual SVIDs; ``validate_x509_svid`` is the relying-party check.
"""

from __future__ import annotations

import hashlib
import os
import pwd
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

SPIFFE_ID_RE = re.compile(r"^spiffe://(?P<domain>[a-z0-9.-]+)(?P<path>/[A-Za-z0-9._\-/]*)?$")

_MAX_CHAIN_DEPTH = 10


class SvidError(ValueError):
    pass


def is_valid_spiffe_id(value: Any) -> bool:
    return isinstance(value, str) and SPIFFE_ID_RE.match(value) is not None and "//" not in value.split("://", 1)[1]


def load_pem_certificates(pem_data: Any) -> List[Any]:
    from cryptography import x509

    if isinstance(pem_data, str):
        pem_data = pem_data.encode()
    try:
        return list(x509.load_pem_x509_certificates(pem_data))
    except Exception as exc:  # pragma: no cover
        raise SvidError(f"unparsable PEM certificate(s): {exc}") from exc


def extract_spiffe_id(cert: Any) -> str:
    """Return the SPIFFE ID from an X.509-SVID's SAN URI identities."""
    from cryptography import x509

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except Exception as exc:
        raise SvidError("SVID has no SubjectAlternativeName extension") from exc
    for name in san.get_values_for_type(x509.UniformResourceIdentifier):
        if is_valid_spiffe_id(name):
            return name
    raise SvidError("SVID SAN contains no spiffe:// URI identity")


def _is_in_date(cert: Any, now: datetime) -> bool:
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def _ca_basic_constraints(cert: Any) -> tuple[bool, Optional[int]]:
    """Return (is_ca, path_length) from BasicConstraints; (False, None) if absent."""
    from cryptography import x509

    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False, None
    return bool(bc.ca), bc.path_length


def _verify_direct_issuer(cert: Any, issuer: Any) -> bool:
    """Cryptographically verify *cert* was directly signed by *issuer*.

    Supports ECDSA (P-256/P-384/P-521), RSA (PKCS#1 v1.5 and PSS), and
    Ed25519/Ed448 via cryptography's verify_directly_issued_by().
    """
    try:
        cert.verify_directly_issued_by(issuer)
        return True
    except Exception:
        return False


def _cert_fingerprint(cert: Any) -> bytes:
    from cryptography.hazmat.primitives import hashes

    return cert.fingerprint(hashes.SHA256())


def _walk_chain_to_bundle(
    current: Any,
    intermediates: Sequence[Any],
    bundle: Sequence[Any],
    *,
    now: datetime,
    visited: Set[bytes],
    intermediates_below: int,
) -> bool:
    """Recursively verify *current* -> intermediate(s) -> trust bundle root.

    Every issuer (intermediate or root) must:
      1. Be within its [not_valid_before_utc, not_valid_after_utc] window at *now*.
      2. Carry BasicConstraints(ca=True) with path_length >= intermediates_below (if set).
      3. Cryptographically verify *current*'s signature (ECDSA, RSA, Ed25519).
    """
    if intermediates_below > _MAX_CHAIN_DEPTH:
        return False

    # Base case: current is directly signed by a valid, in-date CA root in the bundle.
    for root in bundle:
        if not _is_in_date(root, now):
            continue
        is_ca, path_len = _ca_basic_constraints(root)
        if not is_ca:
            continue
        if path_len is not None and intermediates_below > path_len:
            continue
        if _verify_direct_issuer(current, root):
            return True

    # Recursive case: current is directly signed by a valid, in-date CA intermediate.
    for inter in intermediates:
        fp = _cert_fingerprint(inter)
        if fp in visited:
            continue
        if not _is_in_date(inter, now):
            continue
        is_ca, path_len = _ca_basic_constraints(inter)
        if not is_ca:
            continue
        if path_len is not None and intermediates_below > path_len:
            continue
        if not _verify_direct_issuer(current, inter):
            continue
        next_visited = visited | {fp}
        if _walk_chain_to_bundle(
            inter,
            intermediates,
            bundle,
            now=now,
            visited=next_visited,
            intermediates_below=intermediates_below + 1,
        ):
            return True

    return False


def validate_x509_svid(
    svid_pem: Any,
    trust_bundle_pems: Sequence[Any],
    *,
    expected_spiffe_id: Optional[str] = None,
    at_time: Optional[datetime] = None,
) -> str:
    """Validate an X.509-SVID: well-formed, in-date, strict chain-trusted.

    Returns the SPIFFE ID on success; raises SvidError otherwise.
    Verifies cryptographic signatures at every hop from leaf -> intermediate(s)
    -> trust bundle root, supporting ECDSA (P-256/P-384/P-521), RSA, and
    Ed25519, while enforcing BasicConstraints(ca=True), path_length, and
    validity windows on every certificate in the chain.
    """
    certs = load_pem_certificates(svid_pem)
    if not certs:
        raise SvidError("empty SVID")
    leaf = certs[0]
    spiffe_id = extract_spiffe_id(leaf)
    if expected_spiffe_id is not None and spiffe_id != expected_spiffe_id:
        raise SvidError(f"SVID identity {spiffe_id!r} != expected {expected_spiffe_id!r}")

    # SPIFFE X.509-SVID spec: leaf SVID must not be a CA certificate.
    leaf_is_ca, _ = _ca_basic_constraints(leaf)
    if leaf_is_ca:
        raise SvidError("SVID leaf certificate must not have BasicConstraints(ca=True)")

    now = at_time or datetime.now(timezone.utc)
    if now < leaf.not_valid_before_utc:
        raise SvidError("SVID not yet valid")
    if now > leaf.not_valid_after_utc:
        raise SvidError("SVID expired")

    bundle: List[Any] = []
    for pem in trust_bundle_pems or []:
        bundle.extend(load_pem_certificates(pem))
    if not bundle:
        raise SvidError("empty trust bundle")

    intermediates = certs[1:]
    verified = _walk_chain_to_bundle(
        leaf,
        intermediates,
        bundle,
        now=now,
        visited={_cert_fingerprint(leaf)},
        intermediates_below=0,
    )
    if not verified:
        raise SvidError("SVID does not chain to trust bundle")
    return spiffe_id


# ---------------------------------------------------------------------------
# Workload selectors (mirrors SPIRE unix + systemd workload attestors)
# ---------------------------------------------------------------------------

_SYSTEMD_UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")


def _proc_status(pid: int, proc_root: str) -> Dict[str, Any]:
    data: Dict[str, Any] = {}
    try:
        with open(os.path.join(proc_root, str(pid), "status"), encoding="utf-8") as fh:
            for line in fh:
                if ":" in line:
                    key, _, rest = line.partition(":")
                    data[key.strip()] = rest.strip()
    except OSError:
        pass
    return data


def workload_selectors(
    pid: int,
    *,
    proc_root: str = "/proc",
    hash_max_bytes: int = 64 * 1024 * 1024,
) -> List[str]:
    """Derive SPIRE-style selectors for a local process."""
    selectors: List[str] = []
    status = _proc_status(pid, proc_root)
    uid_field = status.get("Uid", "")
    gid_field = status.get("Gid", "")
    uids = uid_field.split()
    gids = gid_field.split()
    if uids:
        uid = int(uids[0])
        selectors.append(f"unix:uid:{uid}")
        try:
            selectors.append(f"unix:user:{pwd.getpwuid(uid).pw_name}")
        except KeyError:
            pass
    if gids:
        gid = int(gids[0])
        selectors.append(f"unix:gid:{gid}")
        try:
            import grp

            selectors.append(f"unix:group:{grp.getgrgid(gid).gr_name}")
        except KeyError:
            pass
        for extra in gids[1:]:
            selectors.append(f"unix:supplementary_gid:{extra}")

    exe_path: Optional[str] = None
    try:
        exe_path = os.readlink(os.path.join(proc_root, str(pid), "exe"))
        exe_path = exe_path.removesuffix(" (deleted)")
    except OSError:
        exe_path = None
    if exe_path:
        selectors.append(f"unix:path:{exe_path}")
        try:
            if os.path.getsize(exe_path) <= hash_max_bytes:
                digest = hashlib.sha256()
                with open(exe_path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        digest.update(chunk)
                selectors.append(f"unix:sha256:{digest.hexdigest()}")
        except OSError:
            pass

    try:
        with open(os.path.join(proc_root, str(pid), "cgroup"), encoding="utf-8") as fh:
            for line in fh:
                parts = line.strip().split(":")
                if len(parts) == 3 and parts[2].startswith("/"):
                    unit = parts[2].rsplit("/", 1)[-1]
                    if unit.endswith((".service", ".slice", ".scope")):
                        selectors.append(f"systemd:id:{unit}")
                        base = unit.split("@")[0] + ".service" if "@" in unit else unit
                        for directory in _SYSTEMD_UNIT_DIRS:
                            candidate = os.path.join(directory, base)
                            if os.path.exists(candidate):
                                selectors.append(f"systemd:fragment_path:{candidate}")
                                break
                        break
    except OSError:
        pass
    return selectors


@dataclass
class RegistrationEntry:
    """SPIRE registration entry (selector-matching subset)."""

    spiffe_id: str
    selectors: List[str] = field(default_factory=list)
    dns_names: List[str] = field(default_factory=list)
    ttl_seconds: int = 3600

    def matches(self, selectors: Iterable[str]) -> bool:
        # Fail closed: an entry with no selectors must never match arbitrary workloads.
        if not self.selectors:
            return False
        have = set(selectors)
        return all(sel in have for sel in self.selectors)


def match_registration_entry(selectors: Sequence[str], entries: Sequence[RegistrationEntry]) -> Optional[RegistrationEntry]:
    """Return the most specific entry whose selectors all match, or None."""
    matches = [e for e in entries if e.matches(selectors)]
    if not matches:
        return None
    return max(matches, key=lambda e: len(e.selectors))
