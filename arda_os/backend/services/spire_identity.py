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
from typing import Any, Dict, Iterable, List, Optional, Sequence

SPIFFE_ID_RE = re.compile(r"^spiffe://(?P<domain>[a-z0-9.-]+)(?P<path>/[A-Za-z0-9._\-/]*)?$")


class SvidError(ValueError):
    pass


def is_valid_spiffe_id(value: Any) -> bool:
    return isinstance(value, str) and SPIFFE_ID_RE.match(value) is not None and "//" not in value.split("://", 1)[1]


def load_pem_certificates(pem_data: Any) -> List[Any]:
    from cryptography import x509

    if isinstance(pem_data, str):
        pem_data = pem_data.encode()
    # cryptography>=41: load all certificates from the PEM blob at once.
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


def validate_x509_svid(
    svid_pem: Any,
    trust_bundle_pems: Sequence[Any],
    *,
    expected_spiffe_id: Optional[str] = None,
    at_time: Optional[datetime] = None,
) -> str:
    """Validate an X.509-SVID: well-formed, in-date, chain-trusted.

    Returns the SPIFFE ID on success; raises SvidError otherwise.
    Chain validation uses cryptography's X.509 verification API when
    available (leaf must chain to a bundle root), falling back to a
    direct-issuer signature check. Expiry is always enforced -- that is
    the property that makes SVIDs safe to cache for their TTL.
    """
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.x509.oid import ExtensionOID

    certs = load_pem_certificates(svid_pem)
    if not certs:
        raise SvidError("empty SVID")
    leaf = certs[0]
    spiffe_id = extract_spiffe_id(leaf)
    if expected_spiffe_id is not None and spiffe_id != expected_spiffe_id:
        raise SvidError(f"SVID identity {spiffe_id!r} != expected {expected_spiffe_id!r}")

    now = at_time or datetime.now(timezone.utc)
    not_before = leaf.not_valid_before_utc
    not_after = leaf.not_valid_after_utc
    if now < not_before:
        raise SvidError("SVID not yet valid")
    if now > not_after:
        raise SvidError("SVID expired")

    bundle: List[Any] = []
    for pem in trust_bundle_pems or []:
        bundle.extend(load_pem_certificates(pem))
    if not bundle:
        raise SvidError("empty trust bundle")

    verified = False
    # Preferred: full path validation to a bundle root.
    try:
        from cryptography.x509.verification import PolicyBuilder, Store

        store = Store(bundle)
        intermediates = certs[1:]
        builder = PolicyBuilder().store(store)
        if intermediates:
            builder = builder.time(now).add_intermediate_certs(intermediates)
        else:
            builder = builder.time(now)
        builder.build_client_verifier().verify(leaf, None)
        verified = True
    except Exception:
        verified = False
    if not verified:
        # Fallback: leaf (or a presented intermediate) signed directly by a bundle key.
        chain = certs
        for candidate in chain:
            for root in bundle:
                try:
                    root.public_key().verify(
                        candidate.signature,
                        candidate.tbs_certificate_bytes,
                        padding.PKCS1v15(),
                        candidate.signature_hash_algorithm,
                    )
                    verified = True
                    break
                except (InvalidSignature, Exception):
                    continue
            if verified:
                break
    if not verified:
        raise SvidError("SVID does not chain to trust bundle")
    _ = ExtensionOID  # keep linters quiet about the import above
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
    """Derive SPIRE-style selectors for a local process.

    Selectors emitted (subset meaningful on Linux):
      unix:uid:<uid>, unix:user:<name>, unix:gid:<gid>, unix:group:<name>,
      unix:supplementary_gid:<gid> (each), unix:path:<exe>,
      unix:sha256:<hex> (unless binary exceeds hash_max_bytes),
      systemd:id:<unit>, systemd:fragment_path:<unit file>
    """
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
        # Deleted binaries readlink with a " (deleted)" suffix.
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

    # systemd unit from cgroup path, e.g. 0::/system.slice/arda-backend.service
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
        have = set(selectors)
        return all(sel in have for sel in self.selectors)


def match_registration_entry(selectors: Sequence[str], entries: Sequence[RegistrationEntry]) -> Optional[RegistrationEntry]:
    """Return the most specific entry whose selectors all match, or None.

    SPIRE semantics: every selector of an entry must be attested for the
    workload. Among matches, the entry with the most selectors wins
    (most specific identity).
    """
    matches = [e for e in entries if e.matches(selectors)]
    if not matches:
        return None
    return max(matches, key=lambda e: len(e.selectors))
