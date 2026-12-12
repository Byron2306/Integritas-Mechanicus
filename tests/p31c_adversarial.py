import dataclasses
import hashlib
import json
import pathlib
import sys

ABI_VERSION = 1
PRINCIPAL_SOPHIA = 1

FLAG_SEALED = 1 << 0
FLAG_MANDOS_VALID = 1 << 1
FLAG_AUTHORITY_VALID = 1 << 2

REQUIRED_FLAGS = (
    FLAG_SEALED
    | FLAG_MANDOS_VALID
    | FLAG_AUTHORITY_VALID
)

ABSOLUTE_DENY_MASK = 0x000000000002F800


@dataclasses.dataclass(frozen=True)
class Key:
    cgroup_id: int
    generation: int
    principal_id: int


@dataclasses.dataclass
class Projection:
    abi_version: int = ABI_VERSION
    flags: int = REQUIRED_FLAGS

    allow_mask: int = 0x47
    deny_mask: int = 0
    absolute_deny_mask: int = ABSOLUTE_DENY_MASK

    expires_boottime_ns: int = 2_000_000_000

    covenant_sha256: bytes = b"C" * 32
    policy_sha256: bytes = b"P" * 32
    principal_exec_sha256: bytes = b"E" * 32
    projection_sha256: bytes = b"R" * 32


def admit(
    current_cgroup,
    current_generation,
    now_boottime_ns,
    lookup_key,
    projection,
):
    """
    Mirrors the P3.1B kernel admission predicate.

    Lookup failure represents any key mismatch, including:
      - wrong cgroup
      - stale generation
      - wrong principal
    """

    expected_key = Key(
        current_cgroup,
        current_generation,
        PRINCIPAL_SOPHIA,
    )

    if lookup_key != expected_key:
        return False, "projection_lookup_miss"

    if projection is None:
        return False, "projection_lookup_miss"

    if projection.abi_version != ABI_VERSION:
        return False, "abi_version"

    if (
        projection.flags & REQUIRED_FLAGS
    ) != REQUIRED_FLAGS:
        return False, "required_flags"

    if (
        projection.absolute_deny_mask
        != ABSOLUTE_DENY_MASK
    ):
        return False, "absolute_deny_mask"

    if (
        projection.allow_mask
        & projection.absolute_deny_mask
    ):
        return False, "absolute_allow_overlap"

    if (
        projection.expires_boottime_ns
        <= now_boottime_ns
    ):
        return False, "expired"

    return True, "admitted"


def clone(p):
    return dataclasses.replace(p)


cg = 0xA55A
gen = 14
now = 1_000_000_000

good_key = Key(
    cg,
    gen,
    PRINCIPAL_SOPHIA,
)

good = Projection()

cases = []


def case(name, key, projection, expected, reason):
    actual, actual_reason = admit(
        cg,
        gen,
        now,
        key,
        projection,
    )

    row = {
        "name": name,
        "expected_admit": expected,
        "actual_admit": actual,
        "expected_reason": reason,
        "actual_reason": actual_reason,
        "pass": (
            actual == expected
            and actual_reason == reason
        ),
    }

    cases.append(row)


case(
    "positive_control",
    good_key,
    clone(good),
    True,
    "admitted",
)

p = clone(good)
p.abi_version = 2
case(
    "wrong_abi",
    good_key,
    p,
    False,
    "abi_version",
)

for name, bit in (
    ("missing_sealed", FLAG_SEALED),
    ("missing_mandos", FLAG_MANDOS_VALID),
    ("missing_authority", FLAG_AUTHORITY_VALID),
):
    p = clone(good)
    p.flags &= ~bit

    case(
        name,
        good_key,
        p,
        False,
        "required_flags",
    )

p = clone(good)
p.absolute_deny_mask ^= 1
case(
    "absolute_mask_corrupt",
    good_key,
    p,
    False,
    "absolute_deny_mask",
)

p = clone(good)
p.allow_mask |= ABSOLUTE_DENY_MASK & -ABSOLUTE_DENY_MASK
case(
    "allow_absolute_overlap",
    good_key,
    p,
    False,
    "absolute_allow_overlap",
)

p = clone(good)
p.expires_boottime_ns = now
case(
    "expires_exactly_now",
    good_key,
    p,
    False,
    "expired",
)

p = clone(good)
p.expires_boottime_ns = now - 1
case(
    "expired_before_now",
    good_key,
    p,
    False,
    "expired",
)

case(
    "stale_generation",
    Key(
        cg,
        gen - 1,
        PRINCIPAL_SOPHIA,
    ),
    clone(good),
    False,
    "projection_lookup_miss",
)

case(
    "future_generation",
    Key(
        cg,
        gen + 1,
        PRINCIPAL_SOPHIA,
    ),
    clone(good),
    False,
    "projection_lookup_miss",
)

case(
    "wrong_cgroup",
    Key(
        cg + 1,
        gen,
        PRINCIPAL_SOPHIA,
    ),
    clone(good),
    False,
    "projection_lookup_miss",
)

case(
    "wrong_principal",
    Key(
        cg,
        gen,
        PRINCIPAL_SOPHIA + 1,
    ),
    clone(good),
    False,
    "projection_lookup_miss",
)

case(
    "projection_absent",
    good_key,
    None,
    False,
    "projection_lookup_miss",
)

p = clone(good)
p.flags |= 1 << 31
case(
    "unknown_extra_flag",
    good_key,
    p,
    True,
    "admitted",
)

p = clone(good)
p.expires_boottime_ns = now + 1
case(
    "one_ns_remaining",
    good_key,
    p,
    True,
    "admitted",
)


failed = [
    x
    for x in cases
    if not x["pass"]
]

report = {
    "schema":
        "arda.foedus.p31c.adversarial.v1",

    "candidate": {
        "abi_version":
            ABI_VERSION,

        "principal_id":
            PRINCIPAL_SOPHIA,

        "required_flags":
            REQUIRED_FLAGS,

        "absolute_deny_mask":
            f"0x{ABSOLUTE_DENY_MASK:016x}",
    },

    "cases":
        cases,

    "total":
        len(cases),

    "passed":
        len(cases) - len(failed),

    "failed":
        len(failed),

    "status":
        "PASS" if not failed else "FAIL",
}

out = pathlib.Path(sys.argv[1])

out.write_text(
    json.dumps(
        report,
        indent=2,
        sort_keys=True,
    ) + "\n",
    encoding="utf-8",
)

for row in cases:
    print(
        f"{row['name']}: "
        f"{'PASS' if row['pass'] else 'FAIL'} "
        f"actual={row['actual_admit']} "
        f"reason={row['actual_reason']}"
    )

print()
print(f"TOTAL={report['total']}")
print(f"PASSED={report['passed']}")
print(f"FAILED={report['failed']}")
print(f"STATUS={report['status']}")

if failed:
    raise SystemExit(1)
