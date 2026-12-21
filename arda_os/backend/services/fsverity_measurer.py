"""Concrete fs-verity digest measurement for Arda kernel projection.

Arda's ``arda_kernel_projection`` defined a ``VerityDigestMeasurer``
*protocol* but shipped no implementation, so the production projection
path could validate manifest formatting without ever measuring a file.
This module is the missing implementation, via fsverity-progs
(``fsverity digest``), which returns the kernel-computed Merkle root:

    $ fsverity digest /path/to/binary
    sha256:6f2b...<64 hex>...

Algorithm IDs follow the kernel enum (``enum fsverity_algorithm_id`` in
include/linux/fsverity.h): 1 = SHA-256, 2 = SHA-512. The returned
``(algorithm_id, digest_hex)`` pair matches
``VerityManifestEntryV1.loader_spec`` / ``fsverity_digest`` fields.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Tuple

FS_VERITY_ALG_SHA256 = 1
FS_VERITY_ALG_SHA512 = 2

_ALG_BY_NAME = {"sha256": FS_VERITY_ALG_SHA256, "sha512": FS_VERITY_ALG_SHA512}
_DIGEST_RE = re.compile(r"^(sha256|sha512):([0-9a-fA-F]+)$")


class FsverityMeasureError(RuntimeError):
    pass


def parse_fsverity_digest_output(output: str) -> Tuple[int, str]:
    """Parse ``fsverity digest`` stdout into (algorithm_id, hex digest)."""
    text = (output or "").strip().splitlines()
    for line in text:
        match = _DIGEST_RE.match(line.strip())
        if match:
            alg_name, digest = match.group(1), match.group(2).lower()
            expected_len = 64 if alg_name == "sha256" else 128
            if len(digest) != expected_len:
                raise FsverityMeasureError(f"fsverity digest has wrong length for {alg_name}: {len(digest)}")
            return _ALG_BY_NAME[alg_name], digest
    raise FsverityMeasureError(f"no fsverity digest found in output: {output[:200]!r}")


class FsverityCliMeasurer:
    """VerityDigestMeasurer backed by the ``fsverity`` userspace tool."""

    def __init__(self, fsverity_path: str | None = None) -> None:
        self.fsverity_path = fsverity_path or shutil.which("fsverity")

    def measure(self, path: str) -> Tuple[int, str]:
        if self.fsverity_path is None:
            raise FsverityMeasureError("fsverity tool unavailable; cannot measure (fail-closed)")
        try:
            proc = subprocess.run(
                [self.fsverity_path, "digest", path],
                capture_output=True, text=True, timeout=60, check=False,
            )
        except OSError as exc:
            raise FsverityMeasureError(f"fsverity exec failed for {path}: {exc}") from exc
        if proc.returncode != 0:
            raise FsverityMeasureError(
                f"fsverity digest failed for {path} (file may not be verity-enabled): {proc.stderr.strip()[:300]}"
            )
        return parse_fsverity_digest_output(proc.stdout)
