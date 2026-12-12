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
    verify_envelope,
)

from foedus_kernel_abi import (
    pack_kernel_projection,
)

from foedus_projector import (
    FakeMapBackend,
)

from foedus_journal import (
    IntentJournal,
)

from foedus_projector_txn import (
    SimulatedCrash,
    TransactionProjectorError,
    TransactionalProjector,
    recover,
)


HERE = pathlib.Path(
    __file__
).resolve().parent

P1 = (
    HERE.parents[1]
    / "FOEDUS-PROJECTION-R1"
)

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

BOOTTIME_NS = (
    3_000_000_000_000
)


BASE = {
    "decision_id":
        "mandos-p21-0001",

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
        "foedus-p21-nonce-0001",

    "issued_at":
        "2026-12-10T14:00:00+00:00",

    "expires_at":
        "2026-12-10T14:05:00+00:00",

    "allow_effects": [
        "READ_PUBLIC",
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


def envelope_for(nonce):
    decision = copy.deepcopy(
        BASE
    )

    decision[
        "decision_nonce"
    ] = nonce

    projection = compile_projection(
        decision
    )

    return sign_payload(
        projection,
        PRIVATE_KEY,
    )


def build_runtime(td):
    ledger = ReplayLedger(
        td / "ledger.sqlite3"
    )

    journal = IntentJournal(
        td / "journal.sqlite3"
    )

    backend = FakeMapBackend()

    projector = TransactionalProjector(
        public_key_path=PUBLIC_KEY,
        ledger=ledger,
        journal=journal,
        backend=backend,
        verify_envelope=verify_envelope,
        pack_kernel_projection=pack_kernel_projection,
    )

    return (
        ledger,
        journal,
        backend,
        projector,
    )


print("=== NORMAL COMMIT ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p21-"
) as raw:

    td = pathlib.Path(raw)

    (
        ledger,
        journal,
        backend,
        projector,
    ) = build_runtime(td)

    env = envelope_for(
        "p21-normal"
    )

    receipt = projector.project(
        env,
        now_utc=NOW,
        boottime_ns=BOOTTIME_NS,
    )

    assert receipt[
        "state"
    ] == "COMMITTED"

    assert backend.count() == 1

    assert journal.incomplete() == []

    print(
        "NORMAL_TRANSACTION=PASS"
    )

    ledger.close()
    journal.close()


print()
print("=== CRASH AFTER PREPARED ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p21-"
) as raw:

    td = pathlib.Path(raw)

    (
        ledger,
        journal,
        backend,
        projector,
    ) = build_runtime(td)

    env = envelope_for(
        "p21-prepared"
    )

    try:
        projector.project(
            env,
            now_utc=NOW,
            boottime_ns=BOOTTIME_NS,
            crash_after="PREPARED",
        )

    except SimulatedCrash:
        pass

    else:
        raise SystemExit(
            "PREPARED_CRASH_NOT_TRIGGERED"
        )

    assert backend.count() == 0

    receipts = recover(
        journal=journal,
        ledger=ledger,
        backend=backend,
        now_utc=NOW,
    )

    assert receipts[0][
        "recovery"
    ] == "ABORTED_NO_MAP_ROW"

    print(
        "RECOVER_PREPARED_NO_ROW=PASS"
    )

    ledger.close()
    journal.close()


print()
print("=== CRASH AFTER MAP WRITE ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p21-"
) as raw:

    td = pathlib.Path(raw)

    (
        ledger,
        journal,
        backend,
        projector,
    ) = build_runtime(td)

    env = envelope_for(
        "p21-mapwrite"
    )

    try:
        projector.project(
            env,
            now_utc=NOW,
            boottime_ns=BOOTTIME_NS,
            crash_after="MAP_WRITE",
        )

    except SimulatedCrash:
        pass

    else:
        raise SystemExit(
            "MAP_WRITE_CRASH_NOT_TRIGGERED"
        )

    assert backend.count() == 1

    p = env["payload"]

    assert not ledger.seen(
        p["principal_id"],
        p["generation"],
        p["decision_nonce"],
    )

    receipts = recover(
        journal=journal,
        ledger=ledger,
        backend=backend,
        now_utc=NOW,
    )

    assert receipts[0][
        "recovery"
    ] == (
        "COMMITTED_EXISTING_MAP_ROW"
    )

    assert ledger.seen(
        p["principal_id"],
        p["generation"],
        p["decision_nonce"],
    )

    print(
        "RECOVER_AFTER_MAP_WRITE=PASS"
    )

    ledger.close()
    journal.close()


print()
print("=== CRASH AFTER MAP_WRITTEN STATE ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p21-"
) as raw:

    td = pathlib.Path(raw)

    (
        ledger,
        journal,
        backend,
        projector,
    ) = build_runtime(td)

    env = envelope_for(
        "p21-mapwritten"
    )

    try:
        projector.project(
            env,
            now_utc=NOW,
            boottime_ns=BOOTTIME_NS,
            crash_after="MAP_WRITTEN",
        )

    except SimulatedCrash:
        pass

    else:
        raise SystemExit(
            "MAP_WRITTEN_CRASH_NOT_TRIGGERED"
        )

    receipts = recover(
        journal=journal,
        ledger=ledger,
        backend=backend,
        now_utc=NOW,
    )

    assert receipts[0][
        "recovery"
    ] == (
        "COMMITTED_EXISTING_MAP_ROW"
    )

    print(
        "RECOVER_AFTER_MAP_WRITTEN=PASS"
    )

    ledger.close()
    journal.close()


print()
print("=== CRASH AFTER LEDGER COMMIT ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p21-"
) as raw:

    td = pathlib.Path(raw)

    (
        ledger,
        journal,
        backend,
        projector,
    ) = build_runtime(td)

    env = envelope_for(
        "p21-ledger"
    )

    try:
        projector.project(
            env,
            now_utc=NOW,
            boottime_ns=BOOTTIME_NS,
            crash_after="LEDGER",
        )

    except SimulatedCrash:
        pass

    else:
        raise SystemExit(
            "LEDGER_CRASH_NOT_TRIGGERED"
        )

    receipts = recover(
        journal=journal,
        ledger=ledger,
        backend=backend,
        now_utc=NOW,
    )

    assert receipts[0][
        "recovery"
    ] == (
        "COMMITTED_EXISTING_MAP_ROW"
    )

    print(
        "RECOVER_AFTER_LEDGER=PASS"
    )

    ledger.close()
    journal.close()


print()
print("=== RECOVERY MAP MISMATCH ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-p21-"
) as raw:

    td = pathlib.Path(raw)

    (
        ledger,
        journal,
        backend,
        projector,
    ) = build_runtime(td)

    env = envelope_for(
        "p21-mismatch"
    )

    try:
        projector.project(
            env,
            now_utc=NOW,
            boottime_ns=BOOTTIME_NS,
            crash_after="MAP_WRITE",
        )

    except SimulatedCrash:
        pass

    key = next(
        iter(
            backend.rows.keys()
        )
    )

    backend.rows[key] = (
        b"\x00"
        * len(
            backend.rows[key]
        )
    )

    try:
        recover(
            journal=journal,
            ledger=ledger,
            backend=backend,
            now_utc=NOW,
        )

    except TransactionProjectorError as exc:
        assert str(exc) == (
            "recovery_map_value_mismatch"
        )

        print(
            "RECOVERY_MAP_MISMATCH_FAIL_CLOSED=PASS"
        )

    else:
        raise SystemExit(
            "RECOVERY_MAP_MISMATCH_FAIL_CLOSED=FAIL"
        )

    ledger.close()
    journal.close()


print()
print("=== RESULT ===")

print(
    "PROJECTOR_INTENT_JOURNAL=PASS"
)

print(
    "CRASH_AFTER_PREPARED=RECOVERED"
)

print(
    "CRASH_AFTER_MAP_WRITE=RECOVERED"
)

print(
    "CRASH_AFTER_LEDGER=RECOVERED"
)

print(
    "MAP_MISMATCH=FAIL_CLOSED"
)

print(
    "REAL_BPF_MAP_WRITES=0"
)

print(
    "KERNEL_MUTATIONS=0"
)
