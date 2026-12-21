"""in-toto supply-chain attestation for Arda artifacts (in-toto mechanism).

Borrowed mechanism: in-toto/in-toto -- a project owner signs a **layout**
(steps, authorized functionaries, artifact rules); each functionary
records a signed **link** (materials/products hashes + command actually
run); verification replays the chain: the layout signature is verified
against explicit owner public key(s), links must be signed by distinct
authorized functionaries meeting thresholds, and artifact rules
(CREATE/DELETE/MODIFY/ALLOW/DISALLOW/REQUIRE/MATCH) plus inspections
must all pass.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

HASH_ALGS = ("sha256", "sha512")


class InTotoError(ValueError):
    pass


def hash_file(path: str | Path) -> Dict[str, str]:
    digests = {alg: hashlib.new(alg) for alg in HASH_ALGS}
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            for digest in digests.values():
                digest.update(chunk)
    return {alg: d.hexdigest() for alg, d in digests.items()}


def hash_artifacts(paths: Sequence[str | Path], *, base: str | Path = ".") -> Dict[str, Dict[str, str]]:
    """Record {relative_path: {sha256, sha512}} for link materials/products."""
    base_path = Path(base)
    recorded: Dict[str, Dict[str, str]] = {}
    for p in paths:
        path = Path(p)
        try:
            key = str(path.relative_to(base_path))
        except ValueError:
            key = path.name
        recorded[key] = hash_file(path)
    return recorded


def key_id_from_public_pem(public_pem: str | bytes) -> str:
    data = public_pem.encode() if isinstance(public_pem, str) else public_pem
    return hashlib.sha256(data).hexdigest()[:16]


def _sign_payload(payload: Dict[str, Any], private_key_pem: str | bytes) -> Dict[str, Any]:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    key_data = private_key_pem.encode() if isinstance(private_key_pem, str) else private_key_pem
    key = serialization.load_pem_private_key(key_data, password=None)
    message = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    signature = key.sign(
        message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return {"signature": base64.b64encode(signature).decode(), "keyid": key_id_from_public_pem(pub_pem)}


def verify_signature(payload: Dict[str, Any], signature_b64: str, public_pem: str | bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    data = public_pem.encode() if isinstance(public_pem, str) else public_pem
    try:
        pubkey = serialization.load_pem_public_key(data)
        pubkey.verify(
            base64.b64decode(signature_b64),
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, Exception):
        return False


def record_link(
    step: str,
    command: Sequence[str],
    functionary_private_pem: str | bytes,
    materials: Dict[str, Dict[str, str]],
    products: Dict[str, Dict[str, str]],
) -> Dict[str, Any]:
    link = {
        "step": step,
        "command": [str(c) for c in command],
        "materials": materials,
        "products": products,
        "by": None,
    }
    sig = _sign_payload(link, functionary_private_pem)
    link["by"] = sig["keyid"]
    link["signature"] = sig["signature"]
    return link


def sign_layout(layout: Dict[str, Any], owner_private_pem: str | bytes) -> Dict[str, Any]:
    signed = dict(layout)
    signed.setdefault("expires", datetime.now(timezone.utc).isoformat())
    body = _signed_body(signed, is_layout=True)
    signed["signatures"] = [_sign_payload(body, owner_private_pem)]
    return signed


def _signed_body(link_or_layout: Dict[str, Any], is_layout: bool = False) -> Dict[str, Any]:
    body = dict(link_or_layout)
    body.pop("signature", None)
    body.pop("signatures", None)
    if not is_layout and "step" in body:
        body["by"] = None
    return body


def _artifact_hash(entry: Dict[str, str]) -> str:
    return str(entry.get("sha256") or entry.get("sha512") or "")


def _match_pattern(pattern: str, path: str) -> bool:
    return fnmatch.fnmatch(path, pattern)


def _apply_prefix(path: str, prefix: str) -> str:
    if prefix and path.startswith(prefix.rstrip("/") + "/"):
        return path[len(prefix.rstrip("/")) + 1:]
    return path


def _check_rules(
    rules: Sequence[str],
    *,
    own: Dict[str, Dict[str, str]],
    other: Dict[str, Dict[str, str]],
    links_products: Dict[str, Dict[str, Dict[str, str]]],
    step_name: str,
    failures: List[str],
    links_materials: Optional[Dict[str, Dict[str, Dict[str, str]]]] = None,
) -> None:
    """own = artifacts this rule set governs (materials or products dict);
    other = the opposite side of the same step (for MODIFY/DELETE)."""
    for rule in rules:
        tokens = str(rule).split()
        if not tokens:
            continue
        verb = tokens[0].upper()
        if verb == "ALLOW" and len(tokens) >= 2:
            continue
        if verb == "DISALLOW" and len(tokens) >= 2:
            bad = [p for p in own if _match_pattern(tokens[1], p)]
            if bad:
                failures.append(f"step {step_name}: DISALLOW matched {sorted(bad)}")
        elif verb == "CREATE" and len(tokens) >= 2:
            if not any(_match_pattern(tokens[1], p) for p in own):
                failures.append(f"step {step_name}: CREATE not satisfied for {tokens[1]}")
        elif verb == "REQUIRE" and len(tokens) >= 2:
            if tokens[1] not in own:
                failures.append(f"step {step_name}: REQUIRE missing {tokens[1]}")
        elif verb == "MODIFY" and len(tokens) >= 2:
            ok = any(
                _match_pattern(tokens[1], p) and _artifact_hash(own[p]) != _artifact_hash(other.get(p, {}))
                for p in own
            )
            if not ok:
                failures.append(f"step {step_name}: MODIFY not satisfied for {tokens[1]}")
        elif verb == "DELETE" and len(tokens) >= 2:
            remaining = [p for p in own if _match_pattern(tokens[1], p)]
            if remaining:
                failures.append(f"step {step_name}: DELETE but still present {sorted(remaining)}")
        elif verb == "MATCH":
            try:
                pattern = tokens[1]
                idx = tokens.index("WITH")
                side = tokens[idx + 1].upper()
                rest = tokens[idx + 2:]
                src_prefix = ""
                if len(tokens) > 2 and tokens[2].upper() == "IN":
                    src_prefix = tokens[3]
                    rest = tokens[4:] if len(tokens) > 4 else []
                dst_prefix = ""
                if rest and rest[0].upper() == "IN":
                    dst_prefix = rest[1]
                    rest = rest[2:]
                from_step = rest[rest.index("FROM") + 1] if "FROM" in rest else ""
            except Exception:
                failures.append(f"step {step_name}: malformed MATCH rule {rule!r}")
                continue
            if side == "MATERIALS":
                source = (links_materials or {}).get(from_step, {})
            else:
                source = links_products.get(from_step, {})
            unmatched = []
            for path, hashes in own.items():
                if not _match_pattern(pattern, path):
                    continue
                suffix = _apply_prefix(path, src_prefix)
                candidates = {_apply_prefix(p, dst_prefix): h for p, h in source.items()}
                candidate = candidates.get(suffix)
                if candidate is None or _artifact_hash(candidate) != _artifact_hash(hashes):
                    unmatched.append(path)
            if unmatched:
                failures.append(f"step {step_name}: MATCH {rule!r} unmatched {sorted(unmatched)}")
        else:
            failures.append(f"step {step_name}: unsupported rule {rule!r}")


def _verify_layout_signatures(layout: Dict[str, Any], owner_keys: Optional[Dict[str, str]], failures: List[str]) -> None:
    if not owner_keys:
        failures.append("layout owner_keys required")
        return
    sigs = layout.get("signatures")
    if not isinstance(sigs, list) or not sigs:
        failures.append("layout signature missing")
        return
    body = _signed_body(layout, is_layout=True)
    valid_owner_keyids: Set[str] = set()
    for entry in sigs:
        if not isinstance(entry, dict):
            continue
        keyid = str(entry.get("keyid") or "")
        sig_b64 = str(entry.get("signature") or "")
        pub = owner_keys.get(keyid)
        if pub is None:
            continue
        if verify_signature(body, sig_b64, pub):
            valid_owner_keyids.add(keyid)
    if not valid_owner_keyids:
        failures.append("layout signature invalid or untrusted")


def verify_layout(
    layout: Dict[str, Any],
    links: Sequence[Dict[str, Any]],
    functionary_keys: Dict[str, str],
    *,
    owner_keys: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Verify *links* against a signed *layout*. Returns {ok, failures}.

    ``owner_keys`` maps owner keyid -> public PEM and is REQUIRED (fail closed
    on unsigned or untrusted layouts).
    ``functionary_keys`` maps functionary keyid -> public PEM.
    """
    failures: List[str] = []
    _verify_layout_signatures(layout, owner_keys, failures)

    expires = layout.get("expires")
    if expires and str(expires) < datetime.now(timezone.utc).isoformat():
        failures.append("layout expired")

    links_by_step: Dict[str, List[Dict[str, Any]]] = {}
    for link in links:
        links_by_step.setdefault(str(link.get("step", "")), []).append(link)

    accepted_products: Dict[str, Dict[str, Dict[str, str]]] = {}
    accepted_materials: Dict[str, Dict[str, Dict[str, str]]] = {}

    for step in layout.get("steps", []) or []:
        name = str(step.get("name", ""))
        authorized = set(step.get("functionaries", []) or [])
        threshold = int(step.get("threshold", 1) or 1)
        valid: List[Dict[str, Any]] = []
        seen_keyids: Set[str] = set()
        for link in links_by_step.get(name, []):
            keyid = str(link.get("by") or "")
            pub = functionary_keys.get(keyid)
            if pub is None or keyid not in authorized:
                failures.append(f"step {name}: link from unauthorized functionary {keyid!r}")
                continue
            if keyid in seen_keyids:
                failures.append(f"step {name}: duplicate link from functionary {keyid!r}")
                continue
            body = _signed_body(link)
            if not verify_signature(body, str(link.get("signature", "")), pub):
                failures.append(f"step {name}: link signature invalid ({keyid})")
                continue
            seen_keyids.add(keyid)
            valid.append(link)
        if len(valid) < threshold:
            failures.append(f"step {name}: threshold {threshold} not met ({len(valid)} distinct valid links)")
            continue
        chosen = valid[:threshold]
        base_products = chosen[0].get("products", {}) or {}
        for extra in chosen[1:]:
            if (extra.get("products", {}) or {}) != base_products:
                failures.append(f"step {name}: threshold links disagree on products")
        link = chosen[0]
        materials = link.get("materials", {}) or {}
        products = link.get("products", {}) or {}
        accepted_products[name] = products
        accepted_materials[name] = materials
        _check_rules(
            step.get("material_rules", []) or [],
            own=materials,
            other=products,
            links_products=accepted_products,
            step_name=name,
            failures=failures,
            links_materials=accepted_materials,
        )
        _check_rules(
            step.get("product_rules", []) or [],
            own=products,
            other=materials,
            links_products=accepted_products,
            step_name=name,
            failures=failures,
            links_materials=accepted_materials,
        )

    # Always evaluate inspections even when an inspection name is not a step name.
    merged_products: Dict[str, Dict[str, str]] = {}
    for step_prods in accepted_products.values():
        merged_products.update(step_prods)

    for inspection in layout.get("inspections", []) or []:
        name = str(inspection.get("name", ""))
        insp_products = accepted_products.get(name, merged_products)
        _check_rules(
            inspection.get("material_rules", []) or [],
            own=insp_products,
            other={},
            links_products=accepted_products,
            step_name=name,
            failures=failures,
            links_materials=accepted_materials,
        )
        _check_rules(
            inspection.get("product_rules", []) or [],
            own=insp_products,
            other={},
            links_products=accepted_products,
            step_name=name,
            failures=failures,
            links_materials=accepted_materials,
        )

    return {"ok": not failures, "failures": failures}
