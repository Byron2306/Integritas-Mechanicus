#!/usr/bin/env python3

import base64
import datetime as dt
import hashlib
import json
import pathlib
import sqlite3
import subprocess
import tempfile


DOMAIN = b"ARDA/FOEDUS-PROJECTION/v1\x00"

EXPECTED_SCHEMA = (
    "arda.foedus.signed_projection.v1"
)

EXPECTED_PAYLOAD_SCHEMA = (
    "arda.foedus.projection.v1"
)

MAX_CLOCK_SKEW_SECONDS = 30


class VerificationError(ValueError):
    pass


def canonical_bytes(obj):
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def payload_bytes(payload):
    return DOMAIN + canonical_bytes(payload)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def parse_utc(value):
    try:
        result = dt.datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except Exception as exc:
        raise VerificationError(
            "invalid_timestamp"
        ) from exc

    if result.tzinfo is None:
        raise VerificationError(
            "timestamp_without_timezone"
        )

    return result.astimezone(
        dt.timezone.utc
    )


class ReplayLedger:

    def __init__(self, path):
        self.path = pathlib.Path(path)

        self.db = sqlite3.connect(
            self.path
        )

        self.db.execute(
            """
            CREATE TABLE IF NOT EXISTS consumed (
                principal_id INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                decision_nonce TEXT NOT NULL,
                decision_sha256 TEXT NOT NULL,
                projection_sha256 TEXT NOT NULL,
                consumed_at TEXT NOT NULL,
                PRIMARY KEY (
                    principal_id,
                    generation,
                    decision_nonce
                )
            )
            """
        )

        self.db.commit()

    def seen(
        self,
        principal_id,
        generation,
        nonce,
    ):
        row = self.db.execute(
            """
            SELECT 1
            FROM consumed
            WHERE principal_id=?
              AND generation=?
              AND decision_nonce=?
            """,
            (
                principal_id,
                generation,
                nonce,
            ),
        ).fetchone()

        return row is not None

    def consume(
        self,
        projection,
        now,
    ):
        try:
            self.db.execute(
                """
                INSERT INTO consumed (
                    principal_id,
                    generation,
                    decision_nonce,
                    decision_sha256,
                    projection_sha256,
                    consumed_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    projection["principal_id"],
                    projection["generation"],
                    projection["decision_nonce"],
                    projection["decision_sha256"],
                    projection["projection_sha256"],
                    now.isoformat(),
                ),
            )

            self.db.commit()

        except sqlite3.IntegrityError as exc:
            raise VerificationError(
                "replay_detected"
            ) from exc

    def close(self):
        self.db.close()


def verify_signature(
    envelope,
    public_key_path,
):
    try:
        signature = base64.b64decode(
            envelope["signature_b64"],
            validate=True,
        )
    except Exception as exc:
        raise VerificationError(
            "invalid_signature_encoding"
        ) from exc

    body = payload_bytes(
        envelope["payload"]
    )

    with tempfile.TemporaryDirectory(
        prefix="foedus-verify-"
    ) as td:

        td = pathlib.Path(td)

        msg = td / "payload.bin"
        sig = td / "signature.bin"

        msg.write_bytes(body)
        sig.write_bytes(signature)

        rc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                str(public_key_path),
                "-in",
                str(msg),
                "-sigfile",
                str(sig),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode

    if rc != 0:
        raise VerificationError(
            "signature_invalid"
        )


def verify_envelope(
    envelope,
    public_key_path,
    ledger,
    now,
    consume=True,
):

    if envelope.get("schema") != EXPECTED_SCHEMA:
        raise VerificationError(
            "envelope_schema_invalid"
        )

    if envelope.get("domain") != (
        "ARDA/FOEDUS-PROJECTION/v1"
    ):
        raise VerificationError(
            "domain_invalid"
        )

    if envelope.get(
        "signature_algorithm"
    ) != "Ed25519":
        raise VerificationError(
            "signature_algorithm_invalid"
        )

    projection = envelope.get(
        "payload"
    )

    if not isinstance(
        projection,
        dict,
    ):
        raise VerificationError(
            "payload_invalid"
        )

    if projection.get("schema") != (
        EXPECTED_PAYLOAD_SCHEMA
    ):
        raise VerificationError(
            "projection_schema_invalid"
        )

    body = payload_bytes(projection)

    expected_hash = sha256_hex(body)

    if envelope.get(
        "payload_sha256"
    ) != expected_hash:
        raise VerificationError(
            "payload_hash_mismatch"
        )

    verify_signature(
        envelope,
        public_key_path,
    )

    if projection.get(
        "sealed"
    ) is not True:
        raise VerificationError(
            "projection_not_sealed"
        )

    if projection.get(
        "principal_id"
    ) != 1:
        raise VerificationError(
            "principal_invalid"
        )

    issued = parse_utc(
        projection["issued_at"]
    )

    expires = parse_utc(
        projection["expires_at"]
    )

    if expires <= issued:
        raise VerificationError(
            "expiry_invalid"
        )

    if now.tzinfo is None:
        raise VerificationError(
            "verifier_now_without_timezone"
        )

    now = now.astimezone(
        dt.timezone.utc
    )

    skew = dt.timedelta(
        seconds=MAX_CLOCK_SKEW_SECONDS
    )

    if issued > now + skew:
        raise VerificationError(
            "issued_in_future"
        )

    if expires <= now:
        raise VerificationError(
            "projection_expired"
        )

    nonce = projection.get(
        "decision_nonce"
    )

    if not isinstance(
        nonce,
        str,
    ) or not nonce:
        raise VerificationError(
            "nonce_invalid"
        )

    if ledger.seen(
        projection["principal_id"],
        projection["generation"],
        nonce,
    ):
        raise VerificationError(
            "replay_detected"
        )

    if projection.get(
        "mandos_valid"
    ) is not True:
        raise VerificationError(
            "mandos_invalid"
        )

    if projection.get(
        "authority_valid"
    ) is not True:
        raise VerificationError(
            "authority_invalid"
        )

    if consume:
        ledger.consume(
            projection,
            now,
        )

    return projection
