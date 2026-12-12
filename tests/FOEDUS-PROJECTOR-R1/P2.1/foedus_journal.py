#!/usr/bin/env python3

import json
import os
import pathlib
import sqlite3


class JournalError(RuntimeError):
    pass


class IntentJournal:

    VALID_STATES = {
        "PREPARED",
        "MAP_WRITTEN",
        "COMMITTED",
        "ABORTED",
    }

    def __init__(self, path):
        self.path = pathlib.Path(path)

        self.db = sqlite3.connect(
            self.path
        )

        self.db.execute(
            "PRAGMA journal_mode=WAL"
        )

        self.db.execute(
            "PRAGMA synchronous=FULL"
        )

        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS intents (
                txid TEXT PRIMARY KEY,

                principal_id INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                decision_nonce TEXT NOT NULL,

                decision_sha256 TEXT NOT NULL,
                projection_sha256 TEXT NOT NULL,

                kernel_key_sha256 TEXT NOT NULL,
                kernel_value_sha256 TEXT NOT NULL,

                kernel_key_hex TEXT NOT NULL,
                kernel_value_hex TEXT NOT NULL,

                state TEXT NOT NULL,

                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,

                UNIQUE (
                    principal_id,
                    generation,
                    decision_nonce
                )
            )
            """
        )

        self.db.commit()

    def _sync(self):
        self.db.commit()

        fd = os.open(
            self.path,
            os.O_RDONLY
        )

        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def create(
        self,
        *,
        txid,
        principal_id,
        generation,
        decision_nonce,
        decision_sha256,
        projection_sha256,
        kernel_key_sha256,
        kernel_value_sha256,
        kernel_key,
        kernel_value,
        timestamp,
    ):
        try:
            self.db.execute(
                """
                INSERT INTO intents (
                    txid,
                    principal_id,
                    generation,
                    decision_nonce,
                    decision_sha256,
                    projection_sha256,
                    kernel_key_sha256,
                    kernel_value_sha256,
                    kernel_key_hex,
                    kernel_value_hex,
                    state,
                    created_at,
                    updated_at
                )
                VALUES (
                    ?,?,?,?,?,?,?,?,?,?,
                    'PREPARED',?,?
                )
                """,
                (
                    txid,
                    principal_id,
                    generation,
                    decision_nonce,
                    decision_sha256,
                    projection_sha256,
                    kernel_key_sha256,
                    kernel_value_sha256,
                    kernel_key.hex(),
                    kernel_value.hex(),
                    timestamp,
                    timestamp,
                )
            )

            self._sync()

        except sqlite3.IntegrityError as exc:
            raise JournalError(
                "duplicate_intent"
            ) from exc

    def set_state(
        self,
        txid,
        state,
        timestamp,
    ):
        if state not in self.VALID_STATES:
            raise JournalError(
                "invalid_state"
            )

        cur = self.db.execute(
            """
            UPDATE intents
            SET state=?,
                updated_at=?
            WHERE txid=?
            """,
            (
                state,
                timestamp,
                txid,
            )
        )

        if cur.rowcount != 1:
            raise JournalError(
                "unknown_txid"
            )

        self._sync()

    def get(self, txid):
        row = self.db.execute(
            """
            SELECT
                txid,
                principal_id,
                generation,
                decision_nonce,
                decision_sha256,
                projection_sha256,
                kernel_key_sha256,
                kernel_value_sha256,
                kernel_key_hex,
                kernel_value_hex,
                state,
                created_at,
                updated_at
            FROM intents
            WHERE txid=?
            """,
            (txid,)
        ).fetchone()

        if row is None:
            return None

        names = [
            "txid",
            "principal_id",
            "generation",
            "decision_nonce",
            "decision_sha256",
            "projection_sha256",
            "kernel_key_sha256",
            "kernel_value_sha256",
            "kernel_key_hex",
            "kernel_value_hex",
            "state",
            "created_at",
            "updated_at",
        ]

        return dict(
            zip(names, row)
        )

    def incomplete(self):
        rows = self.db.execute(
            """
            SELECT txid
            FROM intents
            WHERE state IN (
                'PREPARED',
                'MAP_WRITTEN'
            )
            ORDER BY created_at, txid
            """
        ).fetchall()

        return [
            self.get(row[0])
            for row in rows
        ]

    def close(self):
        self.db.close()
