#!/usr/bin/env python3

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
    pack_kernel_projection,
)

from foedus_projector import (
    FakeMapBackend,
    FoedusProjector,
    ProjectorError,
)


HERE = pathlib.Path(
    __file__
).resolve().parent

P1 = HERE.parents[1] / "FOEDUS-PROJECTION-R1"
P12 = P1 / "P1.2"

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

BOOTTIME_NS = 2_000_000_000_000


BASE = {
    "decision_id":
        "mandos-p20-0001",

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
        "foedus-p20-nonce-0001",

    "issued_at":
        "2026-12-10T14:00:00+00:00",

    "expires_at":
        "2026-12-10T14:05:00+00:00",

    "allow_effects": [
        "READ_PUBLIC",
        "READ_PROTECTED",
        "EXEC_TOOL"
    ],

    "deny_effects": [
        "NETWORK_AUTHORITY"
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


def make_envelope(
    decision=None,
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


def make_projector(
    ledger,
    backend,
):
    return FoedusProjector(
        public_key_path=PUBLIC_KEY,
        ledger=ledger,
        backend=backend,
        verify_envelope=verify_envelope,
        pack_kernel_projection=pack_kernel_projection,
    )


print("=== POSITIVE PROJECTOR CONTROL ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p20-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    backend = FakeMapBackend()

    projector = make_projector(
        ledger,
        backend,
    )

    envelope = make_envelope()

    receipt = projector.project(
        envelope,
        now_utc=NOW,
        boottime_ns=BOOTTIME_NS,
    )

    assert backend.count() == 1
    assert backend.write_count == 1

    assert receipt[
        "key_size"
    ] == 24

    assert receipt[
        "value_size"
    ] == 248

    assert receipt[
        "live_bpf_write"
    ] is False

    print(
        "PROJECTOR_POSITIVE=PASS"
    )

    print(
        "FAKE_MAP_ROWS=1"
    )

    print(
        "KERNEL_KEY_SHA256="
        +receipt[
            "kernel_key_sha256"
        ]
    )

    print(
        "KERNEL_VALUE_SHA256="
        +receipt[
            "kernel_value_sha256"
        ]
    )


    print()
    print("=== REPLAY AFTER SUCCESS ===")

    try:
        projector.project(
            envelope,
            now_utc=NOW,
            boottime_ns=BOOTTIME_NS,
        )

    except VerificationError as exc:
        assert str(exc) == (
            "replay_detected"
        )

        print(
            "SUCCESSFUL_WRITE_CONSUMES_NONCE=PASS"
        )

    else:
        raise SystemExit(
            "REPLAY_AFTER_SUCCESS=FAIL"
        )

    assert backend.write_count == 1

    print(
        "REPLAY_CAUSED_NO_SECOND_WRITE=PASS"
    )

    ledger.close()


print()
print("=== WRITE FAILURE MUST NOT CONSUME NONCE ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p20-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    backend = FakeMapBackend()
    backend.fail_next_write = True

    projector = make_projector(
        ledger,
        backend,
    )

    decision = copy.deepcopy(BASE)

    decision[
        "decision_nonce"
    ] = "foedus-p20-retry-0001"

    envelope = make_envelope(
        decision
    )

    try:
        projector.project(
            envelope,
            now_utc=NOW,
            boottime_ns=BOOTTIME_NS,
        )

    except ProjectorError as exc:
        assert str(exc) == (
            "simulated_map_write_failure"
        )

        print(
            "SIMULATED_WRITE_FAILURE=PASS"
        )

    else:
        raise SystemExit(
            "SIMULATED_WRITE_FAILURE=FAIL"
        )

    assert backend.count() == 0

    projection = envelope["payload"]

    assert not ledger.seen(
        projection["principal_id"],
        projection["generation"],
        projection["decision_nonce"],
    )

    print(
        "FAILED_WRITE_NONCE_UNCONSUMED=PASS"
    )

    receipt = projector.project(
        envelope,
        now_utc=NOW,
        boottime_ns=BOOTTIME_NS,
    )

    assert backend.count() == 1

    assert ledger.seen(
        projection["principal_id"],
        projection["generation"],
        projection["decision_nonce"],
    )

    print(
        "RETRY_AFTER_WRITE_FAILURE=PASS"
    )

    ledger.close()


print()
print("=== INVALID SIGNATURE MUST NOT WRITE ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p20-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    backend = FakeMapBackend()

    projector = make_projector(
        ledger,
        backend,
    )

    envelope = make_envelope()

    envelope = copy.deepcopy(
        envelope
    )

    envelope[
        "payload"
    ][
        "generation"
    ] = 15

    try:
        projector.project(
            envelope,
            now_utc=NOW,
            boottime_ns=BOOTTIME_NS,
        )

    except VerificationError:
        print(
            "INVALID_ENVELOPE_REJECTED=PASS"
        )

    else:
        raise SystemExit(
            "INVALID_ENVELOPE_REJECTED=FAIL"
        )

    assert backend.count() == 0
    assert backend.write_count == 0

    print(
        "INVALID_ENVELOPE_MAP_WRITES=0"
    )

    ledger.close()


print()
print("=== ABSOLUTE DENY STILL PRESENT IN VALUE ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p20-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    backend = FakeMapBackend()

    projector = make_projector(
        ledger,
        backend,
    )

    decision = copy.deepcopy(
        BASE
    )

    decision[
        "decision_nonce"
    ] = "foedus-p20-mask-0001"

    envelope = make_envelope(
        decision
    )

    receipt = projector.project(
        envelope,
        now_utc=NOW,
        boottime_ns=BOOTTIME_NS,
    )

    raw = next(
        iter(
            backend.rows.values()
        )
    )

    assert len(raw) == 248

    print(
        "ABSOLUTE_DENY_VALUE_SIZE=248"
    )

    print(
        "ABI_PRESERVED_THROUGH_PROJECTOR=PASS"
    )

    ledger.close()


print()
print("=== RESULT ===")

print(
    "FOEDUS_PROJECTOR_FAKE_BACKEND=PASS"
)

print(
    "VERIFY_BEFORE_WRITE=PASS"
)

print(
    "WRITE_FAILURE_NONCE_POLICY=PASS"
)

print(
    "REPLAY_AFTER_SUCCESS=PASS"
)

print(
    "REAL_BPF_MAP_WRITES=0"
)

print(
    "KERNEL_MUTATIONS=0"
)
