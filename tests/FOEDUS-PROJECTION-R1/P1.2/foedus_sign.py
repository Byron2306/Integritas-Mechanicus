#!/usr/bin/env python3

import base64
import hashlib
import json
import pathlib
import subprocess
import tempfile


DOMAIN = b"ARDA/FOEDUS-PROJECTION/v1\x00"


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


def sign_payload(payload, private_key_path):

    body = payload_bytes(payload)

    with tempfile.TemporaryDirectory(
        prefix="foedus-sign-"
    ) as td:

        td = pathlib.Path(td)

        msg = td / "payload.bin"
        sig = td / "signature.bin"

        msg.write_bytes(body)

        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                str(private_key_path),
                "-in",
                str(msg),
                "-out",
                str(sig),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        signature = sig.read_bytes()

    return {
        "schema":
            "arda.foedus.signed_projection.v1",

        "domain":
            "ARDA/FOEDUS-PROJECTION/v1",

        "payload_sha256":
            sha256_hex(body),

        "payload":
            payload,

        "signature_algorithm":
            "Ed25519",

        "signature_b64":
            base64.b64encode(
                signature
            ).decode("ascii"),
    }
