#!/usr/bin/env python3

import hashlib


class TransactionProjectorError(RuntimeError):
    pass


class SimulatedCrash(RuntimeError):
    pass


def sha256_hex(raw):
    return hashlib.sha256(
        raw
    ).hexdigest()


def txid_for(projection):
    material = (
        str(projection["principal_id"])
        + "|"
        + str(projection["generation"])
        + "|"
        + projection["decision_nonce"]
        + "|"
        + projection["projection_sha256"]
    ).encode("utf-8")

    return hashlib.sha256(
        material
    ).hexdigest()


class TransactionalProjector:

    def __init__(
        self,
        *,
        public_key_path,
        ledger,
        journal,
        backend,
        verify_envelope,
        pack_kernel_projection,
    ):
        self.public_key_path = (
            public_key_path
        )

        self.ledger = ledger
        self.journal = journal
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
        crash_after=None,
    ):
        projection = self.verify_envelope(
            envelope,
            self.public_key_path,
            self.ledger,
            now_utc,
            consume=False,
        )

        packed = self.pack_kernel_projection(
            projection,
            now_utc,
            boottime_ns,
        )

        key = packed["key"]
        value = packed["value"]

        txid = txid_for(
            projection
        )

        timestamp = (
            now_utc.isoformat()
        )

        self.journal.create(
            txid=txid,

            principal_id=
                projection[
                    "principal_id"
                ],

            generation=
                projection[
                    "generation"
                ],

            decision_nonce=
                projection[
                    "decision_nonce"
                ],

            decision_sha256=
                projection[
                    "decision_sha256"
                ],

            projection_sha256=
                projection[
                    "projection_sha256"
                ],

            kernel_key_sha256=
                sha256_hex(key),

            kernel_value_sha256=
                sha256_hex(value),

            kernel_key=key,
            kernel_value=value,

            timestamp=timestamp,
        )

        if crash_after == "PREPARED":
            raise SimulatedCrash(
                "crash_after_prepared"
            )

        self.backend.update(
            key,
            value,
        )

        if crash_after == "MAP_WRITE":
            raise SimulatedCrash(
                "crash_after_map_write"
            )

        self.journal.set_state(
            txid,
            "MAP_WRITTEN",
            timestamp,
        )

        if crash_after == "MAP_WRITTEN":
            raise SimulatedCrash(
                "crash_after_map_written"
            )

        self.ledger.consume(
            projection,
            now_utc,
        )

        if crash_after == "LEDGER":
            raise SimulatedCrash(
                "crash_after_ledger"
            )

        self.journal.set_state(
            txid,
            "COMMITTED",
            timestamp,
        )

        return {
            "txid": txid,
            "state": "COMMITTED",
            "kernel_key_sha256":
                sha256_hex(key),
            "kernel_value_sha256":
                sha256_hex(value),
        }


def recover(
    *,
    journal,
    ledger,
    backend,
    now_utc,
):
    receipts = []

    for item in journal.incomplete():

        txid = item["txid"]

        key = bytes.fromhex(
            item["kernel_key_hex"]
        )

        expected_value = bytes.fromhex(
            item["kernel_value_hex"]
        )

        actual_value = backend.lookup(
            key
        )

        principal_id = item[
            "principal_id"
        ]

        generation = item[
            "generation"
        ]

        nonce = item[
            "decision_nonce"
        ]

        ledger_seen = ledger.seen(
            principal_id,
            generation,
            nonce,
        )

        #
        # PREPARED + no backend row:
        # write never became visible.
        #
        if actual_value is None:
            journal.set_state(
                txid,
                "ABORTED",
                now_utc.isoformat(),
            )

            receipts.append({
                "txid": txid,
                "recovery":
                    "ABORTED_NO_MAP_ROW",
            })

            continue

        #
        # A row exists but differs from journal intent.
        # Never silently reconcile this.
        #
        if actual_value != expected_value:
            raise TransactionProjectorError(
                "recovery_map_value_mismatch"
            )

        #
        # Exact intended row exists.
        # If ledger absent, complete the ledger commit.
        #
        if not ledger_seen:

            projection_stub = {
                "principal_id":
                    principal_id,

                "generation":
                    generation,

                "decision_nonce":
                    nonce,

                "decision_sha256":
                    item[
                        "decision_sha256"
                    ],

                "projection_sha256":
                    item[
                        "projection_sha256"
                    ],
            }

            ledger.consume(
                projection_stub,
                now_utc,
            )

        journal.set_state(
            txid,
            "COMMITTED",
            now_utc.isoformat(),
        )

        receipts.append({
            "txid": txid,
            "recovery":
                "COMMITTED_EXISTING_MAP_ROW",
        })

    return receipts
