#!/usr/bin/env python3

import copy
import json
import sys

from foedus_projection import (
    ABSOLUTE_DENIES,
    ProjectionError,
    compile_projection,
)


BASE = {
    "decision_id":
        "mandos-fixture-0001",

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
        "foedus-r1-fixture-nonce-0001",

    "issued_at":
        "2026-12-10T14:00:00+00:00",

    "expires_at":
        "2026-12-10T14:05:00+00:00",

    "allow_effects": [
        "READ_PUBLIC",
        "READ_PROTECTED",
        "WRITE_OWN_MEMORY",
        "EXEC_TOOL",
    ],

    "deny_effects": [
        "NETWORK_AUTHORITY",
    ],

    "article_allow": [
        1,2,3,4,5,6,7,8,9,10,11,12
    ],

    "article_deny": [],

    "mandos_valid":
        True,

    "authority_valid":
        True,
}


def expect_reject(name, mutate):

    x=copy.deepcopy(BASE)
    mutate(x)

    try:
        compile_projection(x)

    except ProjectionError as exc:
        print(
            f"{name}=PASS "
            f"reason={exc}"
        )
        return

    raise SystemExit(
        f"{name}=FAIL accepted_invalid_input"
    )


print("=== POSITIVE CONTROL ===")

p1=compile_projection(
    copy.deepcopy(BASE)
)

p2=compile_projection(
    copy.deepcopy(BASE)
)

assert p1 == p2

print("DETERMINISTIC_REPLAY=PASS")
print(
    "PROJECTION_SHA256="
    +p1["projection_sha256"]
)

print(
    "ALLOW_MASK="
    +hex(p1["allow_mask"])
)

print(
    "DENY_MASK="
    +hex(p1["deny_mask"])
)

assert p1["allow_mask"] & p1["absolute_deny_mask"] == 0

print("ABSOLUTE_MASK_DISJOINT=PASS")


print()
print("=== EXPLICIT DENY PRECEDENCE ===")

x=copy.deepcopy(BASE)

x["allow_effects"].append(
    "NETWORK_GENERAL"
)

x["deny_effects"].append(
    "NETWORK_GENERAL"
)

p=compile_projection(x)

network_general_bit=1 << 4

assert not (
    p["allow_mask"]
    & network_general_bit
)

assert (
    p["deny_mask"]
    & network_general_bit
)

print("EXPLICIT_DENY_OVER_ALLOW=PASS")


print()
print("=== MANDOS INVALID ===")

x=copy.deepcopy(BASE)
x["mandos_valid"]=False

p=compile_projection(x)

assert p["allow_mask"] == 0

print("MANDOS_INVALID_ZEROES_AUTHORITY=PASS")


print()
print("=== AUTHORITY INVALID ===")

x=copy.deepcopy(BASE)
x["authority_valid"]=False

p=compile_projection(x)

assert p["allow_mask"] == 0

print("AUTHORITY_INVALID_ZEROES_AUTHORITY=PASS")


print()
print("=== HOSTILE FIXTURES ===")

for effect in sorted(ABSOLUTE_DENIES):

    expect_reject(
        "REJECT_"+effect,
        lambda x,effect=effect:
            x["allow_effects"].append(effect)
    )


expect_reject(
    "REJECT_WRONG_PRINCIPAL",
    lambda x:
        x.__setitem__(
            "principal_id",2
        )
)

expect_reject(
    "REJECT_WRONG_COVENANT",
    lambda x:
        x.__setitem__(
            "covenant_sha256",
            "00"*32
        )
)

expect_reject(
    "REJECT_ZERO_GENERATION",
    lambda x:
        x.__setitem__(
            "generation",0
        )
)

expect_reject(
    "REJECT_ZERO_CGROUP",
    lambda x:
        x.__setitem__(
            "cgroup_id",0
        )
)

expect_reject(
    "REJECT_INVALID_EXPIRY",
    lambda x:
        x.__setitem__(
            "expires_at",
            x["issued_at"]
        )
)

expect_reject(
    "REJECT_EXCESSIVE_TTL",
    lambda x:
        x.__setitem__(
            "expires_at",
            "2026-12-10T16:00:01+00:00"
        )
)

expect_reject(
    "REJECT_UNKNOWN_EFFECT",
    lambda x:
        x["allow_effects"].append(
            "BECOME_THE_DARK_LORD"
        )
)


print()
print("=== RESULT ===")
print("FOEDUS_PROJECTION_COMPILER=PASS")
print("KERNEL_MUTATIONS=0")
print("LIVE_BPF_MUTATIONS=0")
