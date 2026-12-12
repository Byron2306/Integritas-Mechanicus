#!/usr/bin/env python3

import base64
import copy
import datetime as dt
import pathlib
import tempfile

from foedus_projection import (
    compile_projection,
)

from foedus_sign import (
    sign_payload,
)

from foedus_verify import (
    ReplayLedger,
    VerificationError,
    verify_envelope,
)

from foedus_kernel_abi import (
    ABI_VERSION,
    FLAG_AUTHORITY_VALID,
    FLAG_MANDOS_VALID,
    FLAG_SEALED,
    KEY_SIZE,
    VALUE_SIZE,
    KernelABIError,
    pack_kernel_projection,
    unpack_key,
    unpack_value,
)


HERE = pathlib.Path(
    __file__
).resolve().parent

P12 = HERE.parent / "P1.2"

PRIVATE_KEY = (
    P12 /
    "QUALIFICATION-ONLY-ed25519.key"
)

PUBLIC_KEY = (
    P12 /
    "QUALIFICATION-ONLY-ed25519.pub.pem"
)


NOW = dt.datetime(
    2026, 12, 10,
    14, 2, 0,
    tzinfo=dt.timezone.utc,
)

BOOTTIME_NS = 1_000_000_000_000


BASE = {
    "decision_id":
        "mandos-p13-0001",

    "principal_id":
        1,

    "cgroup_id":
        424242,

    "generation":
        14,

    "covenant_sha256":
        "98c79f2accb281da2377bf54d86cadb825d5319d3555c318fdaf696a479f99c8",

    "policy_sha256":
        "11" * 32,

    "principal_exec_sha256":
        "22" * 32,

    "decision_nonce":
        "foedus-p13-nonce-0001",

    "issued_at":
        "2026-12-10T14:00:00+00:00",

    "expires_at":
        "2026-12-10T14:05:00+00:00",

    "allow_effects": [
        "READ_PUBLIC",
        "EXEC_TOOL",
    ],

    "deny_effects": [
        "NETWORK_AUTHORITY",
    ],

    "article_allow": [
        1,2,3,4,5,6,
        7,8,9,10,11,12
    ],

    "article_deny": [],

    "mandos_valid":
        True,

    "authority_valid":
        True,
}


def build_envelope(
    decision=None
):
    if decision is None:
        decision = copy.deepcopy(
            BASE
        )

    projection = compile_projection(
        decision
    )

    return sign_payload(
        projection,
        PRIVATE_KEY,
    )


print("=== CRYPTOGRAPHIC SIGNATURE BITFLIP ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p13-ledger-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    envelope = build_envelope()

    raw = bytearray(
        base64.b64decode(
            envelope["signature_b64"]
        )
    )

    raw[0] ^= 0x01

    envelope["signature_b64"] = (
        base64.b64encode(
            bytes(raw)
        ).decode("ascii")
    )

    try:
        verify_envelope(
            envelope,
            PUBLIC_KEY,
            ledger,
            NOW,
        )

    except VerificationError as exc:
        assert str(exc) == (
            "signature_invalid"
        )

        print(
            "VALID_BASE64_SIGNATURE_BITFLIP=PASS "
            "reason=signature_invalid"
        )

    else:
        raise SystemExit(
            "SIGNATURE_BITFLIP=FAIL"
        )

    ledger.close()


print()
print("=== POSITIVE ABI CONTROL ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p13-ledger-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    envelope = build_envelope()

    projection = verify_envelope(
        envelope,
        PUBLIC_KEY,
        ledger,
        NOW,
        consume=False,
    )

    packed = pack_kernel_projection(
        projection,
        NOW,
        BOOTTIME_NS,
    )

    key = unpack_key(
        packed["key"]
    )

    value = unpack_value(
        packed["value"]
    )

    assert len(
        packed["key"]
    ) == KEY_SIZE

    assert len(
        packed["value"]
    ) == VALUE_SIZE

    assert KEY_SIZE == 24
    assert VALUE_SIZE == 248

    assert key == {
        "cgroup_id": 424242,
        "generation": 14,
        "principal_id": 1,
    }

    assert value[
        "abi_version"
    ] == ABI_VERSION

    required_flags = (
        FLAG_SEALED
        | FLAG_MANDOS_VALID
        | FLAG_AUTHORITY_VALID
    )

    assert value[
        "flags"
    ] == required_flags

    assert (
        value["allow_mask"]
        & value["absolute_deny_mask"]
    ) == 0

    expected_expiry = (
        BOOTTIME_NS
        + 180 * 1_000_000_000
    )

    assert value[
        "expires_boottime_ns"
    ] == expected_expiry

    print(
        "KEY_SIZE=24"
    )

    print(
        "VALUE_SIZE=248"
    )

    print(
        "KEY_ROUNDTRIP=PASS"
    )

    print(
        "VALUE_ROUNDTRIP=PASS"
    )

    print(
        "FLAGS_REQUIRED_MASK=0x7"
    )

    print(
        "ABSOLUTE_DENY_DISJOINT=PASS"
    )

    print(
        "UTC_TO_BOOTTIME_EXPIRY=PASS"
    )

    print(
        "EXPIRES_BOOTTIME_NS="
        +str(
            value[
                "expires_boottime_ns"
            ]
        )
    )

    ledger.close()


print()
print("=== EXPIRED AT PROJECTION TIME ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p13-ledger-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    envelope = build_envelope()

    projection = verify_envelope(
        envelope,
        PUBLIC_KEY,
        ledger,
        NOW,
        consume=False,
    )

    expired_now = dt.datetime(
        2026, 12, 10,
        14, 6, 0,
        tzinfo=dt.timezone.utc,
    )

    try:
        pack_kernel_projection(
            projection,
            expired_now,
            BOOTTIME_NS,
        )

    except KernelABIError as exc:
        assert str(exc) == (
            "projection_expired"
        )

        print(
            "EXPIRED_BEFORE_MAP_WRITE=PASS "
            "reason=projection_expired"
        )

    else:
        raise SystemExit(
            "EXPIRED_BEFORE_MAP_WRITE=FAIL"
        )

    ledger.close()


print()
print("=== CORRUPT HASH FIELD ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p13-ledger-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    envelope = build_envelope()

    projection = verify_envelope(
        envelope,
        PUBLIC_KEY,
        ledger,
        NOW,
        consume=False,
    )

    projection = copy.deepcopy(
        projection
    )

    projection[
        "policy_sha256"
    ] = "xyz"

    try:
        pack_kernel_projection(
            projection,
            NOW,
            BOOTTIME_NS,
        )

    except KernelABIError as exc:
        print(
            "MALFORMED_HASH_REJECTED=PASS "
            f"reason={exc}"
        )

    else:
        raise SystemExit(
            "MALFORMED_HASH_REJECTED=FAIL"
        )

    ledger.close()


print()
print("=== RESULT ===")

print(
    "FOEDUS_KERNEL_ABI=PASS"
)

print(
    "CRYPTO_SIGNATURE_TAMPER_GATE=PASS"
)

print(
    "BOOTTIME_EXPIRY_MODEL=PASS"
)

print(
    "LIVE_MAP_WRITES=0"
)

print(
    "KERNEL_MUTATIONS=0"
)
