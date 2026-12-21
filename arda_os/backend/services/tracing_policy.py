"""Tetragon-style TracingPolicy evaluation for Arda events (library subset).

Borrowed mechanism: cilium/tetragon ``TracingPolicy`` -- declarative
selectors (``matchBinaries`` / ``matchArgs`` / process selectors) paired
with actions (``Post`` = emit/alert, ``Sigkill`` = terminate,
``Override`` = spoof a return value). Arda's kernel projection could only
express "mode + generation + redline count"; this gives its userspace
event plane (audit tailer / Valinor hooks / ringbuf consumer) a real
policy language with Tetragon-compatible vocabulary, evaluated in-process
today and consumable by a future Tetragon deployment unchanged.

Policy format (JSON; YAML accepted if PyYAML is installed)::

    {"name": "protect-shadow",
     "kprobes": [{"call": "security_file_permission",
                  "selectors": [{"matchBinaries": [{"operator": "In", "values": ["/usr/sbin/sshd"]}],
                                 "matchArgs": [{"index": 1, "operator": "Equal", "values": ["4"]}],
                                 "matchActions": [{"action": "Sigkill"}]}]}]}

Events are dicts: ``{"binary": str, "comm": str, "args": [str, ...],
"path": str, "pid": int, ...}``. ``matchArgs`` index N compares
``args[N]``; index-free arg selectors also test ``event["path"]``.
"""

from __future__ import annotations

import fnmatch
import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

ACTION_POST = "Post"
ACTION_SIGKILL = "Sigkill"
ACTION_OVERRIDE = "Override"
ACTION_NONE = "None"


@dataclass
class Selector:
    match_binaries: List[Dict[str, Any]] = field(default_factory=list)
    match_args: List[Dict[str, Any]] = field(default_factory=list)
    match_actions: List[Dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "Selector":
        return cls(
            match_binaries=raw.get("matchBinaries", []),
            match_args=raw.get("matchArgs", []),
            match_actions=raw.get("matchActions", []),
        )


@dataclass
class TracingPolicy:
    name: str
    selectors: List[Selector] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "TracingPolicy":
        selectors: List[Selector] = []
        for probe_kind in ("kprobes", "tracepoints", "lsm_hooks", "hooks"):
            for probe in raw.get(probe_kind, []) or []:
                for sel in probe.get("selectors", []) or []:
                    selectors.append(Selector.from_dict(sel))
        # Also accept a flattened {"selectors": [...]} policy.
        for sel in raw.get("selectors", []) or []:
            selectors.append(Selector.from_dict(sel))
        metadata = raw.get("metadata", {}) or {}
        return cls(name=str(metadata.get("name") or raw.get("name") or "unnamed"), selectors=selectors, raw=raw)


@dataclass
class Decision:
    action: str = ACTION_NONE
    policy_name: str = ""
    reason: str = ""
    override_return: Optional[int] = None
    rate_limited: bool = False
    matched: bool = False


def _operator_match(operator: str, actual: str, values: List[str]) -> bool:
    if operator in ("In", "Equal"):
        return actual in values
    if operator == "NotIn":
        return actual not in values
    if operator == "Prefix":
        return any(actual.startswith(v) for v in values)
    if operator == "Postfix":
        return any(actual.endswith(v) for v in values)
    if operator == "Contains":
        return any(v in actual for v in values)
    if operator == "Re":
        return any(re.search(v, actual) for v in values)
    if operator == "Glob":
        return any(fnmatch.fnmatch(actual, v) for v in values)
    raise ValueError(f"unknown TracingPolicy operator: {operator}")


def _parse_rate_limit(value: Any) -> Optional[float]:
    """Tetragon rateLimit strings like '1m', '30s' -> seconds."""
    if not value:
        return None
    text = str(value).strip()
    multipliers = {"us": 1e-6, "ms": 1e-3, "s": 1.0, "m": 60.0, "h": 3600.0}
    for suffix in ("us", "ms", "s", "m", "h"):
        if text.endswith(suffix):
            try:
                return float(text[: -len(suffix)]) * multipliers[suffix]
            except ValueError:
                return None
    try:
        return float(text)
    except ValueError:
        return None


class TracingPolicyEngine:
    """Evaluates a set of TracingPolicies against event dicts."""

    def __init__(self, policies: Optional[List[TracingPolicy]] = None) -> None:
        self.policies: List[TracingPolicy] = list(policies or [])
        self._last_fired: Dict[str, float] = {}

    @classmethod
    def load_file(cls, path: str | Path) -> "TracingPolicyEngine":
        text = Path(path).read_text(encoding="utf-8")
        raw: Any = None
        try:
            raw = json.loads(text)
        except json.JSONDecodeError:
            try:
                import yaml  # type: ignore

                raw = yaml.safe_load(text)
            except Exception as exc:
                raise ValueError(f"policy {path} is neither JSON nor YAML: {exc}") from exc
        if isinstance(raw, list):
            policies = [TracingPolicy.from_dict(item) for item in raw]
        else:
            policies = [TracingPolicy.from_dict(raw)]
        return cls(policies)

    @classmethod
    def load_directory(cls, directory: str | Path) -> "TracingPolicyEngine":
        policies: List[TracingPolicy] = []
        for path in sorted(Path(directory).glob("*.json")) + sorted(Path(directory).glob("*.yaml")):
            policies.append(TracingPolicyEngine.load_file(path).policies[0])
        return cls(policies)

    def _selector_matches(self, selector: Selector, event: Dict[str, Any]) -> bool:
        binary = str(event.get("binary") or event.get("exe") or event.get("path") or "")
        comm = str(event.get("comm") or "")
        for cond in selector.match_binaries:
            operator = str(cond.get("operator", "In"))
            values = [str(v) for v in cond.get("values", [])]
            if not (_operator_match(operator, binary, values) or _operator_match(operator, comm, values)):
                return False
        args = event.get("args") or []
        for cond in selector.match_args:
            operator = str(cond.get("operator", "Equal"))
            values = [str(v) for v in cond.get("values", [])]
            index = cond.get("index")
            if index is None:
                candidates = [str(a) for a in args] + [str(event.get("path", ""))]
                if not any(_operator_match(operator, c, values) for c in candidates):
                    return False
            else:
                idx = int(index)
                actual = str(args[idx]) if 0 <= idx < len(args) else ""
                # Tetragon indexes args by probe arg; events that carry a
                # path at that position (file hooks) work via fall-through:
                if idx == 0 and not actual and event.get("path"):
                    actual = str(event["path"])
                if not _operator_match(operator, actual, values):
                    return False
        return True

    def evaluate(self, event: Dict[str, Any]) -> Decision:
        """Most severe matching action wins: Override > Sigkill > Post."""
        severity = {ACTION_POST: 1, ACTION_SIGKILL: 2, ACTION_OVERRIDE: 3}
        best = Decision()
        for policy in self.policies:
            for selector in policy.selectors:
                if not self._selector_matches(selector, event):
                    continue
                for action_spec in selector.match_actions or [{"action": ACTION_POST}]:
                    action = str(action_spec.get("action", ACTION_POST))
                    if action not in severity:
                        continue
                    rate = _parse_rate_limit(action_spec.get("rateLimit"))
                    key = f"{policy.name}:{action}:{event.get('binary', '')}:{event.get('pid', '')}"
                    now = time.time()
                    if rate is not None and now - self._last_fired.get(key, -1e18) < rate:
                        if best.action == ACTION_NONE:
                            best = Decision(action=action, policy_name=policy.name, matched=True, rate_limited=True, reason="rateLimit")
                        continue
                    self._last_fired[key] = now
                    if severity[action] >= severity.get(best.action, 0):
                        best = Decision(
                            action=action,
                            policy_name=policy.name,
                            matched=True,
                            reason=f"policy {policy.name} matched ({action})",
                            override_return=action_spec.get("return") if action == ACTION_OVERRIDE else None,
                        )
        return best
