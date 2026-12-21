"""KubeArmor-style host/workload runtime policy for Arda (KubeArmor mechanism).

Borrowed mechanism: kubearmor/KubeArmor ``KubeArmorHostPolicy`` /
``KubeArmorPolicy`` -- declarative restrictions over process execution,
file access, network protocols, devices and capabilities, each with
``fromSource`` scoping, ``ownerOnly``, directory/pattern matching and an
``action: Audit|Block``; plus per-section ``defaultPosture`` (block =
deny-by-default, audit = complain-only). KubeArmor enforces via LSMs
(AppArmor/SELinux/BPF-LSM) and emits alerts with workload identity.

Arda mapping (bare-metal host, no Kubernetes):
  * "workload" = systemd service / cgroup scope (see spire_identity
    selectors: ``systemd:id`` selects the policy owner);
  * process/file/network/capability events are evaluated here in
    userspace today (audit tailer / Tracee pipeline), and
    ``compile_to_tracing_policy`` projects rules into Arda's
    Tetragon-style TracingPolicy format;
  * the BPF-LSM file_permission/socket_connect hooks enforce the
    kernel-side lockdown posture (see bpf/arda_physical_lsm.c).

Policy JSON mirrors the KubeArmor spec subset. Arda extension:
``spec.allow{Process,File,Network}`` lists used when a section's
defaultPosture is "block" (everything not allowed is blocked), which is
how KubeArmor posture policies are typically authored from generated
allow-lists.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

ACTION_ALLOW = "Allow"
ACTION_AUDIT = "Audit"
ACTION_BLOCK = "Block"


@dataclass
class Decision:
    action: str = ACTION_ALLOW
    policy_name: str = ""
    section: str = ""
    message: str = ""
    severity: int = 0
    matched_rule: str = ""


def _path_matches(spec_path: str, path: str) -> bool:
    return path == spec_path


def _dir_matches(directory: str, path: str, recursive: bool) -> bool:
    directory = directory.rstrip("/")
    if path == directory:
        return True
    return bool(recursive and path.startswith(directory + "/"))


def _source_ok(rule: Dict[str, Any], event: Dict[str, Any]) -> bool:
    sources = rule.get("fromSource") or []
    if not sources:
        return True
    source = str(event.get("source_binary") or event.get("source") or "")
    return any(source == s.get("path") for s in sources if isinstance(s, dict))


def _owner_ok(rule: Dict[str, Any], event: Dict[str, Any]) -> bool:
    if not rule.get("ownerOnly"):
        return True
    return event.get("uid") is not None and event.get("uid") == event.get("owner_uid")


def _entry_ok(entry: Dict[str, Any], event: Dict[str, Any]) -> bool:
    return _source_ok(entry, event) and _owner_ok(entry, event)


def _rule_matches(kind: str, rule: Dict[str, Any], event: Dict[str, Any]) -> bool:
    # fromSource/ownerOnly may sit on the section group or on each entry
    # (KubeArmor spec: per-entry). Group-level source gates everything;
    # entry-level constraints are checked in each loop below.
    if not _source_ok(rule, event):
        return False
    if kind == "process":
        target = str(event.get("binary") or event.get("path") or "")
        for entry in rule.get("matchPaths", []) or []:
            if _entry_ok(entry, event) and _path_matches(str(entry.get("path", "")), target):
                return True
            if _entry_ok(entry, event) and entry.get("execname") and target.rsplit("/", 1)[-1] == entry["execname"]:
                return True
        for entry in rule.get("matchDirectories", []) or []:
            if _entry_ok(entry, event) and _dir_matches(str(entry.get("dir", "")), target, bool(entry.get("recursive"))):
                return True
        for entry in rule.get("matchPatterns", []) or []:
            if _entry_ok(entry, event) and re.fullmatch(str(entry.get("pattern", "")), target):
                return True
    elif kind == "file":
        target = str(event.get("path") or "")
        access = str(event.get("access") or "read").lower()
        for entry in rule.get("matchPaths", []) or []:
            if _entry_ok(entry, event) and _path_matches(str(entry.get("path", "")), target) and _access_ok(entry, access):
                return True
        for entry in rule.get("matchDirectories", []) or []:
            if _entry_ok(entry, event) and _dir_matches(str(entry.get("dir", "")), target, bool(entry.get("recursive"))) and _access_ok(entry, access):
                return True
        for entry in rule.get("matchPatterns", []) or []:
            if _entry_ok(entry, event) and re.fullmatch(str(entry.get("pattern", "")), target) and _access_ok(entry, access):
                return True
    elif kind == "network":
        protocol = str(event.get("protocol") or "").upper()
        for entry in rule.get("matchProtocols", []) or []:
            if _entry_ok(entry, event) and str(entry.get("protocol", "")).upper() == protocol:
                return True
    elif kind == "capabilities":
        capability = str(event.get("capability") or "").upper()
        for entry in rule.get("matchCapabilities", []) or []:
            if _entry_ok(entry, event) and str(entry.get("capability", "")).upper() == capability:
                return True
    elif kind == "device":
        dev_class = str(event.get("device_class") or "")
        for entry in rule.get("matchDevice", []) or []:
            if _entry_ok(entry, event) and str(entry.get("class", "")) == dev_class:
                return True
    return False


def _access_ok(rule: Dict[str, Any], access: str) -> bool:
    if rule.get("readOnly"):
        return access in ("read", "r", "open_read")
    return True


@dataclass
class KubeArmorPolicy:
    name: str
    spec: Dict[str, Any] = field(default_factory=dict)
    severity: int = 0
    tags: List[str] = field(default_factory=list)
    message: str = ""

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "KubeArmorPolicy":
        spec = raw.get("spec", {}) or {}
        metadata = raw.get("metadata", {}) or {}
        return cls(
            name=str(metadata.get("name") or raw.get("name") or "unnamed"),
            spec=spec,
            severity=int(spec.get("severity", 0) or 0),
            tags=list(spec.get("tags", []) or []),
            message=str(spec.get("message", "") or ""),
        )

    @property
    def action(self) -> str:
        action = str(self.spec.get("action", "Block"))
        return ACTION_AUDIT if action.lower() == "audit" else ACTION_BLOCK

    def posture(self, section: str) -> str:
        posture = (self.spec.get("defaultPosture") or {}).get(section, "")
        return str(posture).lower()  # "block" | "audit" | ""

    def allow_list(self, section: str) -> List[Dict[str, Any]]:
        allow = self.spec.get("allow") or {}
        camel = {"process": "allowProcess", "file": "allowFile", "network": "allowNetwork"}.get(section, "")
        for key in (section, camel):  # accept spec.allow.file and spec.allow.allowFile
            if key and allow.get(key):
                return list(allow.get(key) or [])
        return []


class KubeArmorEngine:
    """Evaluates KubeArmor-style policies against runtime events."""

    def __init__(self, policies: Optional[List[KubeArmorPolicy]] = None) -> None:
        self.policies: List[KubeArmorPolicy] = list(policies or [])

    @classmethod
    def load_file(cls, path: str | Path) -> "KubeArmorEngine":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        items = raw if isinstance(raw, list) else [raw]
        return cls([KubeArmorPolicy.from_dict(item) for item in items])

    def evaluate(self, event: Dict[str, Any]) -> Decision:
        """Event: {kind: process|file|network|capabilities|device,
        binary/path, source_binary, uid, owner_uid, access, protocol,
        capability, device_class, systemd_id?}"""
        kind = str(event.get("kind") or "").lower()
        section_map = {"capability": "capabilities", "syscall": "syscalls"}
        section = section_map.get(kind, kind)
        best = Decision(action=ACTION_ALLOW)
        severity_rank = {ACTION_ALLOW: 0, ACTION_AUDIT: 1, ACTION_BLOCK: 2}
        for policy in self.policies:
            # Optional workload scoping: nodeSelector-style systemd id match.
            wanted_unit = (policy.spec.get("selector") or {}).get("systemdId")
            if wanted_unit and event.get("systemd_id") not in (None, wanted_unit):
                continue
            rules = policy.spec.get(section) or {}
            rule_groups = rules if isinstance(rules, list) else [rules]
            for group in rule_groups:
                if not isinstance(group, dict):
                    continue
                # A section dict is a rule itself in KubeArmorHostPolicy shape.
                if _rule_matches(section, group, event):
                    decision = Decision(
                        action=policy.action,
                        policy_name=policy.name,
                        section=section,
                        message=policy.message or f"{policy.name} matched {section} rule",
                        severity=policy.severity,
                        matched_rule=f"{section} rule in {policy.name}",
                    )
                    if severity_rank[decision.action] > severity_rank[best.action]:
                        best = decision
            # Default posture: block/audit anything not explicitly allowed.
            posture = policy.posture(section)
            allow_rules = policy.allow_list(section)
            if posture in ("block", "audit") and allow_rules:
                if not any(_rule_matches(section, r, event) for r in allow_rules):
                    decision = Decision(
                        action=ACTION_BLOCK if posture == "block" else ACTION_AUDIT,
                        policy_name=policy.name,
                        section=section,
                        message=f"defaultPosture {posture} for {section} in {policy.name}",
                        severity=policy.severity,
                    )
                    if severity_rank[decision.action] > severity_rank[best.action]:
                        best = decision
        return best

    def compile_to_tracing_policy(self, policy: KubeArmorPolicy) -> Dict[str, Any]:
        """Project Block file/process rules into Arda TracingPolicy JSON."""
        selectors: List[Dict[str, Any]] = []
        action = "Sigkill" if policy.action == ACTION_BLOCK else "Post"  # tracing_policy actions
        file_spec = policy.spec.get("file") or {}
        for entry in file_spec.get("matchPaths", []) or []:
            selectors.append({
                "matchArgs": [{"index": 0, "operator": "Equal", "values": [str(entry.get("path", ""))]}],
                "matchActions": [{"action": action}],
            })
        process_spec = policy.spec.get("process") or {}
        binaries = [str(e.get("path")) for e in process_spec.get("matchPaths", []) or [] if e.get("path")]
        if binaries:
            selectors.append({
                "matchBinaries": [{"operator": "In", "values": binaries}],
                "matchActions": [{"action": action}],
            })
        return {
            "metadata": {"name": policy.name},
            "kprobes": [{"call": "security_file_permission", "selectors": selectors}],
        }
