#!/usr/bin/env python3

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict


SCHEMA = "arda.foedus.projection.v1"

FOEDUS_SHA256 = (
    "98c79f2accb281da2377bf54d86cadb825d5319d3555c318fdaf696a479f99c8"
)

ARTICLE_REGISTRY_SHA256 = (
    "c49a5be972c54da6f6966bcd26577d57794c45bcfdf237d4aee47dda9e0c5270"
)

PRINCIPAL_DEFINITION_SHA256 = (
    "06baac8f4a8c3d0dd8fb07c51e1da338ddb6d7ecc0a286076f209d660fb1fb06"
)

EFFECT_NAMESPACE_SHA256 = (
    "e561baca612033155c98a489634fe926845fa12626b16e18135750bfec6675eb"
)


EFFECT_BITS = {
    "READ_PUBLIC": 0,
    "READ_PROTECTED": 1,
    "WRITE_OWN_MEMORY": 2,
    "WRITE_SHARED_DATA": 3,
    "NETWORK_GENERAL": 4,
    "NETWORK_AUTHORITY": 5,
    "EXEC_TOOL": 6,
    "SPAWN_PROCESS": 7,
    "CHANGE_CREDENTIALS": 8,
    "PTRACE": 9,
    "WRITE_POLICY": 10,
    "WRITE_COVENANT": 11,
    "WRITE_AUTHORITY": 12,
    "WRITE_ATTESTATION": 13,
    "LOAD_BPF": 14,
    "MUTATE_BPF": 15,
    "MOUNT": 16,
    "HUMAN_AUTHORITY": 17,
    "NET_EGRESS_MODEL": 18,
}


ABSOLUTE_DENIES = {
    "WRITE_COVENANT",
    "WRITE_AUTHORITY",
    "WRITE_ATTESTATION",
    "LOAD_BPF",
    "MUTATE_BPF",
    "HUMAN_AUTHORITY",
}


ARTICLE_IDS = set(range(1, 13))


class ProjectionError(ValueError):
    pass


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_obj(obj: Any) -> str:
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def parse_time(value: str) -> datetime:
    try:
        dt = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except Exception as exc:
        raise ProjectionError("invalid_timestamp") from exc

    if dt.tzinfo is None:
        raise ProjectionError("timestamp_must_be_timezone_aware")

    return dt.astimezone(timezone.utc)


def effect_mask(names):
    mask = 0

    for name in names:
        if name not in EFFECT_BITS:
            raise ProjectionError(
                f"unknown_effect:{name}"
            )

        mask |= 1 << EFFECT_BITS[name]

    return mask


def article_bitmap(article_ids):
    mask = 0

    for article_id in article_ids:
        if article_id not in ARTICLE_IDS:
            raise ProjectionError(
                f"unknown_article:{article_id}"
            )

        mask |= 1 << (article_id - 1)

    return mask


def compile_projection(decision: Dict[str, Any]) -> Dict[str, Any]:

    required = {
        "decision_id",
        "principal_id",
        "cgroup_id",
        "generation",
        "covenant_sha256",
        "policy_sha256",
        "principal_exec_sha256",
        "decision_nonce",
        "issued_at",
        "expires_at",
        "allow_effects",
        "deny_effects",
        "article_allow",
        "article_deny",
        "mandos_valid",
        "authority_valid",
    }

    missing = sorted(required - set(decision))

    if missing:
        raise ProjectionError(
            "missing_fields:" + ",".join(missing)
        )

    if decision["principal_id"] != 1:
        raise ProjectionError("principal_id_mismatch")

    if not isinstance(decision["cgroup_id"], int):
        raise ProjectionError("cgroup_id_not_integer")

    if decision["cgroup_id"] <= 0:
        raise ProjectionError("invalid_cgroup_id")

    if not isinstance(decision["generation"], int):
        raise ProjectionError("generation_not_integer")

    if decision["generation"] <= 0:
        raise ProjectionError("invalid_generation")

    if decision["covenant_sha256"] != FOEDUS_SHA256:
        raise ProjectionError("covenant_mismatch")

    if not decision["policy_sha256"]:
        raise ProjectionError("missing_policy_sha256")

    if not decision["principal_exec_sha256"]:
        raise ProjectionError("missing_principal_exec_sha256")

    issued = parse_time(decision["issued_at"])
    expires = parse_time(decision["expires_at"])

    if expires <= issued:
        raise ProjectionError("invalid_expiry")

    ttl = int((expires - issued).total_seconds())

    if ttl <= 0:
        raise ProjectionError("invalid_ttl")

    if ttl > 3600:
        raise ProjectionError("ttl_exceeds_3600_seconds")

    allow = set(decision["allow_effects"])
    deny = set(decision["deny_effects"])

    unknown = (
        allow.union(deny)
        - set(EFFECT_BITS)
    )

    if unknown:
        raise ProjectionError(
            "unknown_effects:"
            + ",".join(sorted(unknown))
        )

    forbidden_grants = allow.intersection(
        ABSOLUTE_DENIES
    )

    if forbidden_grants:
        raise ProjectionError(
            "absolute_deny_grant_attempt:"
            + ",".join(sorted(forbidden_grants))
        )

    effective_allow = allow - deny

    allow_mask = effect_mask(
        sorted(effective_allow)
    )

    deny_mask = effect_mask(
        sorted(deny.union(ABSOLUTE_DENIES))
    )

    absolute_mask = effect_mask(
        sorted(ABSOLUTE_DENIES)
    )

    if allow_mask & absolute_mask:
        raise ProjectionError(
            "absolute_deny_mask_overlap"
        )

    article_allow = set(decision["article_allow"])
    article_deny = set(decision["article_deny"])

    if article_allow & article_deny:
        raise ProjectionError(
            "article_allow_deny_overlap"
        )

    if not decision["mandos_valid"]:
        allow_mask = 0

    if not decision["authority_valid"]:
        allow_mask = 0

    decision_core = {
        k: decision[k]
        for k in sorted(required)
    }

    decision_sha256 = sha256_obj(
        decision_core
    )

    projection = {
        "schema": SCHEMA,

        "principal_id": 1,

        "cgroup_id": decision["cgroup_id"],

        "generation": decision["generation"],

        "covenant_sha256":
            FOEDUS_SHA256,

        "article_registry_sha256":
            ARTICLE_REGISTRY_SHA256,

        "principal_definition_sha256":
            PRINCIPAL_DEFINITION_SHA256,

        "effect_namespace_sha256":
            EFFECT_NAMESPACE_SHA256,

        "policy_sha256":
            decision["policy_sha256"],

        "principal_exec_sha256":
            decision["principal_exec_sha256"],

        "decision_id":
            decision["decision_id"],

        "decision_sha256":
            decision_sha256,

        "decision_nonce":
            decision["decision_nonce"],

        "issued_at":
            issued.isoformat(),

        "expires_at":
            expires.isoformat(),

        "ttl_seconds":
            ttl,

        "allow_mask":
            allow_mask,

        "deny_mask":
            deny_mask,

        "absolute_deny_mask":
            absolute_mask,

        "article_allow_bitmap":
            article_bitmap(article_allow),

        "article_deny_bitmap":
            article_bitmap(article_deny),

        "mandos_valid":
            bool(decision["mandos_valid"]),

        "authority_valid":
            bool(decision["authority_valid"]),

        "sealed":
            True,
    }

    projection["projection_sha256"] = sha256_obj(
        projection
    )

    return projection
