#!/usr/bin/env python3

import datetime as dt
import hashlib
import struct


ABI_VERSION = 1

FLAG_SEALED = 1 << 0
FLAG_MANDOS_VALID = 1 << 1
FLAG_AUTHORITY_VALID = 1 << 2


# Key:
#
#   u64 cgroup_id
#   u64 generation
#   u64 principal_id
#
# Explicit little-endian representation.
KEY_STRUCT = struct.Struct("<QQQ")


# Value:
#
#   u32 abi_version
#   u32 flags
#
#   u64 allow_mask
#   u64 deny_mask
#   u64 absolute_deny_mask
#
#   u64 article_allow_bitmap
#   u64 article_deny_bitmap
#
#   u64 expires_boottime_ns
#
#   u8 decision_nonce_sha256[32]
#   u8 covenant_sha256[32]
#   u8 policy_sha256[32]
#   u8 principal_exec_sha256[32]
#   u8 decision_sha256[32]
#   u8 projection_sha256[32]
#
VALUE_STRUCT = struct.Struct(
    "<II"
    "QQQQQQ"
    "32s32s32s32s32s32s"
)


KEY_SIZE = KEY_STRUCT.size
VALUE_SIZE = VALUE_STRUCT.size


class KernelABIError(ValueError):
    pass


def parse_utc(value):
    try:
        result = dt.datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except Exception as exc:
        raise KernelABIError(
            "invalid_timestamp"
        ) from exc

    if result.tzinfo is None:
        raise KernelABIError(
            "timestamp_without_timezone"
        )

    return result.astimezone(
        dt.timezone.utc
    )


def hash32_from_hex(name, value):
    if not isinstance(value, str):
        raise KernelABIError(
            f"{name}_not_string"
        )

    if len(value) != 64:
        raise KernelABIError(
            f"{name}_wrong_length"
        )

    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise KernelABIError(
            f"{name}_not_hex"
        ) from exc

    if len(raw) != 32:
        raise KernelABIError(
            f"{name}_wrong_size"
        )

    return raw


def nonce_hash(value):
    if not isinstance(value, str) or not value:
        raise KernelABIError(
            "nonce_invalid"
        )

    return hashlib.sha256(
        value.encode("utf-8")
    ).digest()


def calculate_expiry_boottime_ns(
    projection,
    now_utc,
    boottime_ns,
):
    if now_utc.tzinfo is None:
        raise KernelABIError(
            "now_without_timezone"
        )

    now_utc = now_utc.astimezone(
        dt.timezone.utc
    )

    expires = parse_utc(
        projection["expires_at"]
    )

    remaining = (
        expires - now_utc
    ).total_seconds()

    if remaining <= 0:
        raise KernelABIError(
            "projection_expired"
        )

    if remaining > 3600:
        raise KernelABIError(
            "remaining_ttl_exceeds_limit"
        )

    remaining_ns = int(
        remaining * 1_000_000_000
    )

    result = (
        int(boottime_ns)
        + remaining_ns
    )

    if result <= int(boottime_ns):
        raise KernelABIError(
            "boottime_expiry_invalid"
        )

    return result


def projection_flags(projection):
    flags = 0

    if projection.get("sealed") is True:
        flags |= FLAG_SEALED

    if projection.get("mandos_valid") is True:
        flags |= FLAG_MANDOS_VALID

    if projection.get("authority_valid") is True:
        flags |= FLAG_AUTHORITY_VALID

    required = (
        FLAG_SEALED
        | FLAG_MANDOS_VALID
        | FLAG_AUTHORITY_VALID
    )

    if flags != required:
        raise KernelABIError(
            "projection_flags_not_fully_valid"
        )

    return flags


def pack_kernel_projection(
    projection,
    now_utc,
    boottime_ns,
):
    principal_id = projection.get(
        "principal_id"
    )

    cgroup_id = projection.get(
        "cgroup_id"
    )

    generation = projection.get(
        "generation"
    )

    if principal_id != 1:
        raise KernelABIError(
            "principal_invalid"
        )

    for name, value in (
        ("cgroup_id", cgroup_id),
        ("generation", generation),
        ("principal_id", principal_id),
    ):
        if not isinstance(value, int):
            raise KernelABIError(
                f"{name}_not_integer"
            )

        if value <= 0:
            raise KernelABIError(
                f"{name}_invalid"
            )

        if value > 0xffffffffffffffff:
            raise KernelABIError(
                f"{name}_overflow"
            )

    expires_boottime_ns = (
        calculate_expiry_boottime_ns(
            projection,
            now_utc,
            boottime_ns,
        )
    )

    flags = projection_flags(
        projection
    )

    key = KEY_STRUCT.pack(
        cgroup_id,
        generation,
        principal_id,
    )

    value = VALUE_STRUCT.pack(
        ABI_VERSION,
        flags,

        projection["allow_mask"],
        projection["deny_mask"],
        projection["absolute_deny_mask"],

        projection["article_allow_bitmap"],
        projection["article_deny_bitmap"],

        expires_boottime_ns,

        nonce_hash(
            projection["decision_nonce"]
        ),

        hash32_from_hex(
            "covenant_sha256",
            projection["covenant_sha256"],
        ),

        hash32_from_hex(
            "policy_sha256",
            projection["policy_sha256"],
        ),

        hash32_from_hex(
            "principal_exec_sha256",
            projection[
                "principal_exec_sha256"
            ],
        ),

        hash32_from_hex(
            "decision_sha256",
            projection["decision_sha256"],
        ),

        hash32_from_hex(
            "projection_sha256",
            projection[
                "projection_sha256"
            ],
        ),
    )

    return {
        "key": key,
        "value": value,

        "metadata": {
            "abi_version":
                ABI_VERSION,

            "key_size":
                KEY_SIZE,

            "value_size":
                VALUE_SIZE,

            "expires_boottime_ns":
                expires_boottime_ns,

            "flags":
                flags,
        },
    }


def unpack_key(raw):
    if len(raw) != KEY_SIZE:
        raise KernelABIError(
            "key_size_invalid"
        )

    cgroup_id, generation, principal_id = (
        KEY_STRUCT.unpack(raw)
    )

    return {
        "cgroup_id": cgroup_id,
        "generation": generation,
        "principal_id": principal_id,
    }


def unpack_value(raw):
    if len(raw) != VALUE_SIZE:
        raise KernelABIError(
            "value_size_invalid"
        )

    fields = VALUE_STRUCT.unpack(raw)

    return {
        "abi_version": fields[0],
        "flags": fields[1],

        "allow_mask": fields[2],
        "deny_mask": fields[3],
        "absolute_deny_mask": fields[4],

        "article_allow_bitmap": fields[5],
        "article_deny_bitmap": fields[6],

        "expires_boottime_ns": fields[7],

        "decision_nonce_sha256":
            fields[8].hex(),

        "covenant_sha256":
            fields[9].hex(),

        "policy_sha256":
            fields[10].hex(),

        "principal_exec_sha256":
            fields[11].hex(),

        "decision_sha256":
            fields[12].hex(),

        "projection_sha256":
            fields[13].hex(),
    }
