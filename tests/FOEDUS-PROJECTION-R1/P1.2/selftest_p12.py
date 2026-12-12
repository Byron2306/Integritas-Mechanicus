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


HERE = pathlib.Path(
    __file__
).resolve().parent

PRIVATE_KEY = (
    HERE /
    "QUALIFICATION-ONLY-ed25519.key"
)

PUBLIC_KEY = (
    HERE /
    "QUALIFICATION-ONLY-ed25519.pub.pem"
)


NOW = dt.datetime(
    2026, 12, 10,
    14, 2, 0,
    tzinfo=dt.timezone.utc,
)


BASE = {
    "decision_id":
        "mandos-p12-0001",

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
        "foedus-p12-nonce-0001",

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


def fresh_envelope():
    decision = copy.deepcopy(BASE)

    projection = compile_projection(
        decision
    )

    envelope = sign_payload(
        projection,
        PRIVATE_KEY,
    )

    return envelope


def expect_reject(
    name,
    envelope,
    now=NOW,
):
    with tempfile.TemporaryDirectory(
        prefix="foedus-ledger-"
    ) as td:

        ledger = ReplayLedger(
            pathlib.Path(td) /
            "ledger.sqlite3"
        )

        try:
            verify_envelope(
                envelope,
                PUBLIC_KEY,
                ledger,
                now,
            )

        except VerificationError as exc:
            print(
                f"{name}=PASS "
                f"reason={exc}"
            )

            ledger.close()
            return

        ledger.close()

    raise SystemExit(
        f"{name}=FAIL accepted_invalid_envelope"
    )


print("=== POSITIVE SIGNATURE CONTROL ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-ledger-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    envelope = fresh_envelope()

    p = verify_envelope(
        envelope,
        PUBLIC_KEY,
        ledger,
        NOW,
    )

    print(
        "SIGNED_PROJECTION_VERIFY=PASS"
    )

    print(
        "PROJECTION_SHA256="
        +p["projection_sha256"]
    )

    print(
        "DECISION_NONCE="
        +p["decision_nonce"]
    )


    print()
    print("=== REPLAY CONTROL ===")

    try:
        verify_envelope(
            envelope,
            PUBLIC_KEY,
            ledger,
            NOW,
        )

    except VerificationError as exc:
        assert str(exc) == (
            "replay_detected"
        )

        print(
            "REPLAY_REJECTED=PASS "
            "reason=replay_detected"
        )

    else:
        raise SystemExit(
            "REPLAY_REJECTED=FAIL"
        )

    ledger.close()


print()
print("=== PAYLOAD TAMPER ===")

x = fresh_envelope()

x["payload"]["generation"] = 15

expect_reject(
    "TAMPERED_PAYLOAD_REJECTED",
    x,
)


print()
print("=== SIGNATURE TAMPER ===")

x = fresh_envelope()

sig = x["signature_b64"]

replacement = (
    "A"
    if sig[-1] != "A"
    else "B"
)

x["signature_b64"] = (
    sig[:-1] + replacement
)

expect_reject(
    "TAMPERED_SIGNATURE_REJECTED",
    x,
)


print()
print("=== EXPIRED PROJECTION ===")

x = fresh_envelope()

future_now = dt.datetime(
    2026, 12, 10,
    14, 6, 0,
    tzinfo=dt.timezone.utc,
)

expect_reject(
    "EXPIRED_REJECTED",
    x,
    now=future_now,
)


print()
print("=== FUTURE ISSUE TIME ===")

decision = copy.deepcopy(BASE)

decision["issued_at"] = (
    "2026-12-10T14:04:00+00:00"
)

decision["expires_at"] = (
    "2026-12-10T14:09:00+00:00"
)

projection = compile_projection(
    decision
)

x = sign_payload(
    projection,
    PRIVATE_KEY,
)

expect_reject(
    "FUTURE_ISSUE_REJECTED",
    x,
    now=NOW,
)


print()
print("=== MANDOS FALSE ===")

decision = copy.deepcopy(BASE)
decision["mandos_valid"] = False

projection = compile_projection(
    decision
)

x = sign_payload(
    projection,
    PRIVATE_KEY,
)

expect_reject(
    "MANDOS_FALSE_REJECTED",
    x,
)


print()
print("=== AUTHORITY FALSE ===")

decision = copy.deepcopy(BASE)
decision["authority_valid"] = False

projection = compile_projection(
    decision
)

x = sign_payload(
    projection,
    PRIVATE_KEY,
)

expect_reject(
    "AUTHORITY_FALSE_REJECTED",
    x,
)


print()
print("=== CROSS-GENERATION NONCE ===")

with tempfile.TemporaryDirectory(
    prefix="foedus-ledger-"
) as td:

    ledger = ReplayLedger(
        pathlib.Path(td) /
        "ledger.sqlite3"
    )

    first = fresh_envelope()

    verify_envelope(
        first,
        PUBLIC_KEY,
        ledger,
        NOW,
    )

    decision = copy.deepcopy(BASE)

    decision["generation"] = 15

    projection = compile_projection(
        decision
    )

    second = sign_payload(
        projection,
        PRIVATE_KEY,
    )

    verify_envelope(
        second,
        PUBLIC_KEY,
        ledger,
        NOW,
    )

    print(
        "NONCE_SCOPE_PRINCIPAL_GENERATION=PASS"
    )

    ledger.close()


print()
print("=== RESULT ===")

print(
    "SIGNED_ENVELOPE=PASS"
)

print(
    "REPLAY_LEDGER=PASS"
)

print(
    "FRESHNESS_GATE=PASS"
)

print(
    "SIGNATURE_TAMPER_GATE=PASS"
)

print(
    "PAYLOAD_TAMPER_GATE=PASS"
)

print(
    "QUALIFICATION_AUTHORITY_ONLY=YES"
)

print(
    "PRODUCTION_AUTHORITY_USED=NO"
)
