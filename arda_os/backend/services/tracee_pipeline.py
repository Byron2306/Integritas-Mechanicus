"""Tracee-style normalized event pipeline for Arda (Tracee mechanism).

Borrowed mechanism: aquasecurity/tracee -- eBPF events normalized into a
rich schema (process/thread/parent ids, procName/exe/args, container &
k8s context), enriched at capture time (parent comm, file hashes), then
run through **signature** detections (behavioral rules returning findings
with MITRE mappings) and dispatched to sinks.

Arda's audit tailer emitted raw text-derived payloads and its BCC path
ad-hoc dicts; nothing normalized or enriched them, so detection logic
(Falco rules, KubeArmor evaluation, TracingPolicy) each had to guess the
shape. This pipeline is the single normalization/enrichment/signature
stage:

  raw event (audit payload / tracing event / BPF ringbuf dict)
    -> normalize_event()   Tracee-like schema + Falco dotted fields
    -> enrich_event()      /proc parent comm/exe, exe sha256 (bounded)
    -> SignatureEngine     behavioral signatures (incl. MITRE tags)
    -> sinks               callback / JSONL / memory

The kernel-side producer stays Arda's BPF-LSM deny ringbuf + auditd;
unlike Tracee we do not (yet) attach generic tracepoints from userspace
here -- Tetragon/Falco daemons remain the production sensor option.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh"}
SENSITIVE_FILES = {"/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/passwd"}
TMP_EXEC_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")


@dataclass
class Finding:
    signature: str
    description: str
    severity: str = "medium"
    mitre_tactic: str = ""
    mitre_technique: str = ""
    event: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"signature": self.signature, "description": self.description,
                "severity": self.severity, "mitre_tactic": self.mitre_tactic,
                "mitre_technique": self.mitre_technique, "event": self.event}


def _int_or_zero(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def normalize_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize assorted Arda event shapes into the Tracee-like schema.

    Output carries both Tracee-style keys (processId, parentProcessId,
    procName, exe, args, eventName…) and Falco dotted fields
    (evt.type, proc.name, proc.pid, fd.name, proc.ppid…).
    """
    raw = raw or {}
    pid = _int_or_zero(raw.get("pid") or raw.get("processId") or raw.get("process_id"))
    ppid = _int_or_zero(raw.get("ppid") or raw.get("parentProcessId") or raw.get("parent_process_id"))
    exe = str(raw.get("exe") or raw.get("binary") or raw.get("path") or "")
    comm = str(raw.get("comm") or raw.get("procName") or raw.get("proc_name") or "")
    if exe and not comm:
        comm = exe.rsplit("/", 1)[-1]
    event_name = str(raw.get("eventName") or raw.get("evt_type") or raw.get("type")
                     or raw.get("event_type") or raw.get("kind") or "")
    # audit tailer language -> syscall-ish names falco rules expect
    if event_name in ("exec", "REAL_TIME_AUDIT"):
        event_name = "execve"
    if not event_name and exe:
        event_name = "execve"  # exe-bearing event with no recorded type is an exec
    args_raw = raw.get("args") or raw.get("argv") or []
    if isinstance(args_raw, str):
        args = args_raw.split()
    else:
        args = [str(a) for a in args_raw]
    if not args and raw.get("cmdline"):
        args = str(raw["cmdline"]).split()
    path = str(raw.get("path") or raw.get("fd_name") or raw.get("filePath") or exe)
    event: Dict[str, Any] = {
        "timestamp": raw.get("timestamp") or time.time(),
        "eventName": event_name,
        "processId": pid,
        "threadId": pid,
        "parentProcessId": ppid,
        "hostProcessId": pid,
        "procName": comm,
        "exe": exe,
        "args": args,
        "uid": _int_or_zero(raw.get("uid")),
        "gid": _int_or_zero(raw.get("gid")),
        "filePath": path,
        "cgroupId": str(raw.get("cgroupId") or raw.get("cgroup_id") or ""),
        "containerId": str(raw.get("containerId") or ""),
        "raw": raw,
    }
    # Falco-compatible dotted fields.
    event.update({
        "evt.type": event_name,
        "proc.name": comm,
        "proc.exename": comm,
        "proc.pid": pid,
        "proc.ppid": ppid,
        "proc.exe": exe,
        "proc.cmdline": " ".join(args),
        "proc.uid": event["uid"],
        "proc.gid": event["gid"],
        "fd.name": path,
        "fd.filename": path.rsplit("/", 1)[-1] if path else "",
        "evt.args": args,
    })
    return event


def _proc_comm_exe(pid: int, proc_root: str) -> tuple[str, str, int]:
    comm = ""
    exe = ""
    ppid = 0
    try:
        with open(os.path.join(proc_root, str(pid), "status"), encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("PPid:"):
                    ppid = _int_or_zero(line.split()[1])
                    break
    except (OSError, IndexError):
        pass
    try:
        with open(os.path.join(proc_root, str(pid), "comm"), encoding="utf-8") as fh:
            comm = fh.read().strip()
    except OSError:
        pass
    try:
        exe = os.readlink(os.path.join(proc_root, str(pid), "exe")).removesuffix(" (deleted)")
    except OSError:
        pass
    return comm, exe, ppid


def enrich_event(event: Dict[str, Any], *, proc_root: str = "/proc",
                 hash_exe_max_bytes: int = 64 * 1024 * 1024) -> Dict[str, Any]:
    """Fill parent identity + exe hash from /proc (Tracee-style enrichment)."""
    ppid = int(event.get("parentProcessId") or 0)
    if ppid:
        pcomm, pexe, _ = _proc_comm_exe(ppid, proc_root)
        if pcomm:
            event["parentProcName"] = pcomm
            event["proc.pname"] = pcomm
        if pexe:
            event["parentExe"] = pexe
    pid = int(event.get("processId") or 0)
    if pid and not event.get("procName"):
        comm, exe, _ = _proc_comm_exe(pid, proc_root)
        if comm:
            event["procName"] = comm
            event["proc.name"] = comm
        if exe and not event.get("exe"):
            event["exe"] = exe
    exe_path = event.get("exe") or ""
    if exe_path and not event.get("exeSha256"):
        try:
            if os.path.getsize(exe_path) <= hash_exe_max_bytes:
                digest = hashlib.sha256()
                with open(exe_path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        digest.update(chunk)
                event["exeSha256"] = digest.hexdigest()
                event["proc.sha256"] = event["exeSha256"]
        except OSError:
            pass
    return event


# --------------------------------------------------------------------------
# Signatures (Tracee-style behavioral detections)
# --------------------------------------------------------------------------

class SignatureEngine:
    def __init__(self) -> None:
        self._checks: List[Callable[[Dict[str, Any]], Optional[Finding]]] = [
            self._exec_from_tmp,
            self._shell_from_non_shell,
            self._sensitive_file_read,
            self._ptrace_attach,
        ]

    def evaluate(self, event: Dict[str, Any]) -> List[Finding]:
        findings = []
        for check in self._checks:
            finding = check(event)
            if finding is not None:
                finding.event = {
                    k: event.get(k) for k in
                    ("timestamp", "eventName", "processId", "parentProcessId",
                     "procName", "parentProcName", "exe", "args", "filePath")
                }
                findings.append(finding)
        return findings

    @staticmethod
    def _exec_from_tmp(event: Dict[str, Any]) -> Optional[Finding]:
        exe = str(event.get("exe") or "")
        if event.get("eventName") in ("execve", "exec") and any(exe.startswith(d) for d in TMP_EXEC_DIRS):
            return Finding("exec_from_tmp", f"executable launched from temp dir: {exe}",
                           "high", "Execution", "T1204.001")
        return None

    @staticmethod
    def _shell_from_non_shell(event: Dict[str, Any]) -> Optional[Finding]:
        proc = str(event.get("procName") or "")
        parent = str(event.get("parentProcName") or "")
        if proc in SHELLS and parent and parent not in SHELLS | {"sshd", "login", "sudo", "systemd", "init"}:
            return Finding("shell_spawned_by_non_shell",
                           f"shell {proc} spawned by {parent} (pid {event.get('parentProcessId')})",
                           "medium", "Execution", "T1059")
        return None

    @staticmethod
    def _sensitive_file_read(event: Dict[str, Any]) -> Optional[Finding]:
        path = str(event.get("filePath") or "")
        if path in SENSITIVE_FILES and event.get("eventName") in ("open", "openat", "file_access", ""):
            return Finding("sensitive_file_access", f"sensitive file accessed: {path} by {event.get('exe')}",
                           "medium", "Collection", "T1005")
        return None

    @staticmethod
    def _ptrace_attach(event: Dict[str, Any]) -> Optional[Finding]:
        if event.get("eventName") == "ptrace":
            return Finding("ptrace_attach", "ptrace syscall observed (possible process injection/debug)",
                           "medium", "Defense Evasion", "T1055")
        return None


# --------------------------------------------------------------------------
# Sinks + pipeline
# --------------------------------------------------------------------------

class MemorySink:
    def __init__(self) -> None:
        self.events: List[Dict[str, Any]] = []

    def emit(self, record: Dict[str, Any]) -> None:
        self.events.append(record)


class JsonlSink:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def emit(self, record: Dict[str, Any]) -> None:
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")


class EventPipeline:
    """normalize -> enrich -> signatures -> sinks (+ optional Falco hook)."""

    def __init__(self, *, signatures: Optional[SignatureEngine] = None,
                 sinks: Optional[List[Any]] = None, falco_engine: Any = None,
                 kubearmor_engine: Any = None, proc_root: str = "/proc") -> None:
        self.signatures = signatures or SignatureEngine()
        self.sinks = list(sinks or [])
        self.falco_engine = falco_engine
        self.kubearmor_engine = kubearmor_engine
        self.proc_root = proc_root

    def process(self, raw: Dict[str, Any]) -> Dict[str, Any]:
        event = enrich_event(normalize_event(raw), proc_root=self.proc_root)
        findings = self.signatures.evaluate(event)
        record: Dict[str, Any] = {**event, "findings": [f.to_dict() for f in findings]}
        if self.falco_engine is not None:
            record["falco_alerts"] = [a.to_dict() for a in self.falco_engine.evaluate(event)]
        if self.kubearmor_engine is not None:
            kind = {"execve": "process", "exec": "process",
                    "open": "file", "openat": "file", "file_access": "file"}.get(
                        str(event.get("eventName")), "")
            if kind:
                ka_event = {
                    "kind": kind,
                    "binary": event.get("exe", ""),
                    "path": event.get("filePath", ""),
                    "source_binary": event.get("exe", ""),
                    "uid": event.get("uid"),
                    "access": event.get("access", "read"),
                }
                decision = self.kubearmor_engine.evaluate(ka_event)
                record["kubearmor"] = {
                    "action": decision.action, "policy": decision.policy_name,
                    "message": decision.message,
                }
        for sink in self.sinks:
            sink.emit(record)
        return record
