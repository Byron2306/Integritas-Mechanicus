"""Fleet-style scheduled queries + host vitals for Arda (Fleet/osquery mechanism).

Borrowed mechanism: fleetdm/fleet distributes **scheduled queries**
(osquery packs: named SQL queries with intervals and platform
constraints) to agents and collects distributed results + host vitals
(system info, users, software inventory, listening ports…). The server
sees device posture continuously instead of by SSH-ing in.

Arda had no endpoint-visibility loop: attestation proved boot/exec
posture, but nothing reported users, software, or listening services.
This module is the agent-side core, sized for one sovereign host:

  * collectors producing osquery-table-shaped rows (system_info,
    uptime, users, processes, listening_ports, software_packages),
  * query packs {name, platform, queries{name: {query, interval}}};
    queries may be a collector/table name or `SELECT * FROM <table>`
    with one `WHERE col = 'value'` equality filter,
  * `FleetAgentCore.run_due(pack, now)` scheduler returning a Fleet-style
    distributed-result payload {host_id, results{query: rows}, status}.

Collectors read /proc, /etc/os-release, /etc/passwd and dpkg status --
no osqueryd binary required. A real osquery/Fleet deployment can replace
the executor while keeping the pack/result shapes.
"""

from __future__ import annotations

import json
import os
import re
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


def _read_os_release(root: str = "/") -> Dict[str, str]:
    data: Dict[str, str] = {}
    try:
        for line in Path(root, "etc/os-release").read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                data[key.strip()] = value.strip().strip('"')
    except OSError:
        pass
    return data


def collect_system_info(proc_root: str = "/proc", root: str = "/") -> List[Dict[str, Any]]:
    osrel = _read_os_release(root)
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = "unknown"
    try:
        kernel = Path(proc_root, "sys/kernel/osrelease").read_text().strip()
    except OSError:
        kernel = "unknown"
    return [{
        "hostname": hostname,
        "cpu_type": _cpu_model(proc_root),
        "hardware_model": _dmi_product(root),
        "os_version": osrel.get("VERSION", ""),
        "osquery_version": "arda-fleet-core-1",
        "platform": "linux",
        "platform_like": osrel.get("ID_LIKE", osrel.get("ID", "")),
        "kernel": kernel,
        "computer_name": hostname,
    }]


def _cpu_model(proc_root: str) -> str:
    try:
        for line in Path(proc_root, "cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return "unknown"


def _dmi_product(root: str) -> str:
    try:
        return Path(root, "sys/class/dmi/id/product_name").read_text().strip()
    except OSError:
        return "unknown"


def collect_uptime(proc_root: str = "/proc") -> List[Dict[str, Any]]:
    try:
        seconds = float(Path(proc_root, "uptime").read_text().split()[0])
    except (OSError, IndexError, ValueError):
        seconds = 0.0
    return [{"total_seconds": int(seconds), "days": int(seconds // 86400),
             "hours": int(seconds % 86400 // 3600), "minutes": int(seconds % 3600 // 60)}]


def collect_users(root: str = "/") -> List[Dict[str, Any]]:
    users = []
    try:
        for line in Path(root, "etc/passwd").read_text(encoding="utf-8").splitlines():
            parts = line.split(":")
            if len(parts) >= 6:
                users.append({"username": parts[0], "uid": _safe_int(parts[2]),
                              "gid": _safe_int(parts[3]), "description": parts[4],
                              "directory": parts[5], "shell": (parts[6] if len(parts) > 6 else "")})
    except OSError:
        pass
    return users


def _safe_int(value: str) -> int:
    try:
        return int(value)
    except ValueError:
        return -1


def collect_processes(proc_root: str = "/proc", limit: int = 512) -> List[Dict[str, Any]]:
    rows = []
    try:
        pids = sorted(int(p.name) for p in Path(proc_root).iterdir() if p.name.isdigit())
    except OSError:
        return rows
    for pid in pids[:limit]:
        base = Path(proc_root, str(pid))
        try:
            status = (base / "status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        fields = {}
        for line in status.splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                fields[k.strip()] = v.strip()
        try:
            cmdline = (base / "cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace").strip()
        except OSError:
            cmdline = ""
        try:
            exe = os.readlink(base / "exe")
        except OSError:
            exe = ""
        rows.append({
            "pid": pid,
            "ppid": _safe_int(fields.get("PPid", "0")),
            "name": fields.get("Name", "") or cmdline.split()[0] if cmdline else fields.get("Name", ""),
            "path": exe,
            "cmdline": cmdline,
            "uid": _safe_int(fields.get("Uid", "0").split()[0]) if fields.get("Uid") else -1,
            "euid": _safe_int(fields.get("Uid", "0").split()[1]) if fields.get("Uid") and len(fields["Uid"].split()) > 1 else -1,
        })
    return rows


_TCP_STATES = {"01": "ESTABLISHED", "0A": "LISTEN", "02": "SYN_SENT", "06": "TIME_WAIT"}


def collect_listening_ports(proc_root: str = "/proc") -> List[Dict[str, Any]]:
    rows = []
    for file_name, protocol in (("net/tcp", "TCP"), ("net/tcp6", "TCP6")):
        try:
            lines = Path(proc_root, file_name).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            local = parts[1]
            state = parts[3].upper()
            if state != "0A":
                continue
            try:
                port = int(local.rsplit(":", 1)[1], 16)
            except (IndexError, ValueError):
                continue
            rows.append({"port": port, "protocol": protocol, "state": "LISTEN",
                         "address": "0.0.0.0"})
    return rows


def collect_software_packages(root: str = "/") -> List[Dict[str, Any]]:
    packages = []
    status_path = Path(root, "var/lib/dpkg/status") if root != "/" else Path("/var/lib/dpkg/status")
    try:
        text = status_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return packages
    for block in text.split("\n\n"):
        fields: Dict[str, str] = {}
        for line in block.splitlines():
            if ":" in line and not line.startswith(" "):
                k, _, v = line.partition(":")
                fields[k.strip()] = v.strip()
        if fields.get("Status", "").startswith("install ok installed") and fields.get("Package"):
            packages.append({"name": fields["Package"], "version": fields.get("Version", ""),
                             "source": "dpkg", "arch": fields.get("Architecture", "")})
    return packages


COLLECTORS = {
    "system_info": collect_system_info,
    "uptime": collect_uptime,
    "users": collect_users,
    "processes": collect_processes,
    "listening_ports": collect_listening_ports,
    "software_packages": collect_software_packages,
    # osquery aliases
    "os_info": collect_system_info,
    "listening_ports": collect_listening_ports,
    "deb_packages": collect_software_packages,
    "dpkg_packages": collect_software_packages,
}


@dataclass
class QueryPack:
    name: str
    platform: str = "any"
    queries: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "QueryPack":
        return cls(name=str(raw.get("name", "pack")), platform=str(raw.get("platform", "any")),
                   queries=dict(raw.get("queries", {}) or {}))


def _platform_ok(pack_platform: str) -> bool:
    return pack_platform in ("any", "", "linux") or os.name == "posix" and pack_platform == "linux"


_SELECT_RE = re.compile(r"^\s*select\s+.+?\s+from\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:where\s+([A-Za-z0-9_.]+)\s*=\s*'([^']*)')?\s*;?\s*$",
                        re.IGNORECASE)


def run_query(query: str, *, proc_root: str = "/proc", root: str = "/") -> List[Dict[str, Any]]:
    """Resolve a pack query string to collector rows.

    Accepts a bare collector/table name or `SELECT ... FROM <table>`
    with an optional single equality WHERE filter.
    """
    text = (query or "").strip()
    match = _SELECT_RE.match(text)
    table = text
    where_col = where_val = None
    if match:
        table = match.group(1)
        where_col, where_val = match.group(2), match.group(3)
    collector = COLLECTORS.get(table)
    if collector is None:
        raise ValueError(f"unknown collector/table {table!r} in query {query!r}")
    import inspect as _inspect

    params = _inspect.signature(collector).parameters
    kwargs: Dict[str, Any] = {}
    if "proc_root" in params:
        kwargs["proc_root"] = proc_root
    if "root" in params:
        kwargs["root"] = root
    rows = collector(**kwargs)  # type: ignore[operator]
    if where_col:
        rows = [r for r in rows if str(r.get(where_col, "")) == where_val]
    return rows


class FleetAgentCore:
    """Agent-side pack scheduler + distributed-result payload builder."""

    def __init__(self, host_id: Optional[str] = None, *, proc_root: str = "/proc", root: str = "/") -> None:
        self.host_id = host_id or socket.gethostname()
        self.proc_root = proc_root
        self.root = root
        self._last_run: Dict[str, float] = {}

    def due_queries(self, pack: QueryPack, now: Optional[float] = None) -> List[str]:
        if not _platform_ok(pack.platform):
            return []
        moment = time.time() if now is None else now
        due = []
        for name, spec in pack.queries.items():
            interval = int(spec.get("interval", 3600) or 3600)
            if name not in self._last_run:
                due.append(name)
                continue
            if moment - self._last_run[name] >= interval:
                due.append(name)
        return due

    def run_pack(self, pack: QueryPack, *, now: Optional[float] = None) -> Dict[str, Any]:
        moment = time.time() if now is None else now
        results: Dict[str, List[Dict[str, Any]]] = {}
        statuses: Dict[str, str] = {}
        for name in self.due_queries(pack, now=moment):
            spec = pack.queries[name]
            try:
                results[name] = run_query(str(spec.get("query", name)), proc_root=self.proc_root, root=self.root)
                statuses[name] = "ok"
            except Exception as exc:
                results[name] = []
                statuses[name] = f"error: {exc}"
            self._last_run[name] = moment
        return {
            "host_id": self.host_id,
            "pack": pack.name,
            "timestamp": moment,
            "results": results,
            "statuses": statuses,
        }

    def host_vitals(self) -> Dict[str, Any]:
        """One-shot posture snapshot (feeds attestation evidence)."""
        return {
            "system_info": collect_system_info(self.proc_root, self.root),
            "uptime": collect_uptime(self.proc_root),
            "listening_ports": collect_listening_ports(self.proc_root),
        }
