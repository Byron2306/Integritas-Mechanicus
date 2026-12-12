#!/usr/bin/env python3

import hashlib


class ProjectorError(RuntimeError):
    pass


class FakeMapBackend:
    """
    Qualification-only backend.

    It deliberately does not know about /sys/fs/bpf,
    bpftool, map FDs, pin paths, or kernel syscalls.
    """

    def __init__(self):
        self.rows = {}
        self.fail_next_write = False
        self.write_count = 0

    def update(self, key, value):
        if not isinstance(key, bytes):
            raise ProjectorError("backend_key_not_bytes")

        if not isinstance(value, bytes):
            raise ProjectorError("backend_value_not_bytes")

        if self.fail_next_write:
            self.fail_next_write = False
            raise ProjectorError(
                "simulated_map_write_failure"
            )

        self.rows[key] = value
        self.write_count += 1

    def lookup(self, key):
        return self.rows.get(key)

    def delete(self, key):
        self.rows.pop(key, None)

    def count(self):
        return len(self.rows)


def sha256_hex(raw):
    return hashlib.sha256(raw).hexdigest()


class FoedusProjector:

    def __init__(
        self,
        *,
        public_key_path,
        ledger,
        backend,
        verify_envelope,
        pack_kernel_projection,
    ):
        self.public_key_path = public_key_path
        self.ledger = ledger
        self.backend = backend

        self.verify_envelope = (
            verify_envelope
        )

        self.pack_kernel_projection = (
            pack_kernel_projection
        )

    def project(
        self,
        envelope,
        *,
        now_utc,
        boottime_ns,
    ):
        #
        # 1. Verify cryptographic and semantic envelope,
        #    but DO NOT consume replay identity yet.
        #
        projection = self.verify_envelope(
            envelope,
            self.public_key_path,
            self.ledger,
            now_utc,
            consume=False,
        )

        #
        # 2. Translate into the exact fixed kernel ABI.
        #
        packed = self.pack_kernel_projection(
            projection,
            now_utc,
            boottime_ns,
        )

        key = packed["key"]
        value = packed["value"]

        #
        # 3. Qualification backend write.
        #
        # If this throws, nonce must remain unused.
        #
        self.backend.update(
            key,
            value,
        )

        #
        # 4. Consume nonce only after successful write.
        #
        # P2.1 will add crash-recovery journaling for
        # the write-success / ledger-commit boundary.
        #
        self.ledger.consume(
            projection,
            now_utc,
        )

        receipt = {
            "schema":
                "arda.foedus.projector_receipt.v1",

            "principal_id":
                projection["principal_id"],

            "generation":
                projection["generation"],

            "cgroup_id":
                projection["cgroup_id"],

            "decision_nonce":
                projection["decision_nonce"],

            "decision_sha256":
                projection["decision_sha256"],

            "projection_sha256":
                projection["projection_sha256"],

            "kernel_key_sha256":
                sha256_hex(key),

            "kernel_value_sha256":
                sha256_hex(value),

            "key_size":
                len(key),

            "value_size":
                len(value),

            "backend":
                "FAKE_QUALIFICATION_ONLY",

            "live_bpf_write":
                False,
        }

        return receipt
