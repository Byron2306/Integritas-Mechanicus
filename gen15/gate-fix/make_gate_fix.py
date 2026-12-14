#!/usr/bin/python3
"""GEN15 permanent fix for the postboot gate active_generation leak (FINDINGS-20261214.md).

    python3 make_gate_fix.py [--check]

Input : release/post_boot_valinor_gate.py, a byte copy of the installed
        /usr/lib/arda/src/arda_os/kernel/valinor/scripts/post_boot_valinor_gate.py (sha256 1394541c...).
Output: post_boot_valinor_gate.py (patched) and post_boot_valinor_gate.gen15-fix.patch (unified diff).

The gate mirrors the active generation into ITS OWN cgroup (arda-valinor-postboot.service, a new cgroup id every 5-min
timer start) and never removed it, filling arda_active_generation_map (1024). The fix records what the mirror wrote
(a ledger, filled row by row so a failure half way is covered) and removes exactly those rows in a finally: clause of the
attestation try block: active_generation first (the cgroup returns to unscoped = gen14 allow), then the measured_exec rows.
It never removes rows for the source (manifest) cgroup or for a cgroup that is not the postboot unit's own, and if the
selector delete is refused (the campaign-d service forbids it) it keeps the measured rows so the gate never denies itself.
Exact-string edits with exact counts; aborts on drift. Installing it is a root runbook step (NEEDS Byron)."""
import difflib, hashlib, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RELEASE = HERE / 'release/post_boot_valinor_gate.py'
OUT = HERE / 'post_boot_valinor_gate.py'
PATCH = HERE / 'post_boot_valinor_gate.gen15-fix.patch'
RELEASE_SHA256 = '1394541c410464f745a8a4375229cf8e230e82141a3e97b48b6bf1895c45b1e8'
INSTALLED = '/usr/lib/arda/src/arda_os/kernel/valinor/scripts/post_boot_valinor_gate.py'

CLEANUP = '''

POSTBOOT_UNIT_CGROUP = "arda-valinor-postboot.service"


def _cleanup_current_cgroup_projection(service: OsEnforcementService, ledger: dict | None) -> dict:
    """GEN15 gate-leak fix: remove the rows this run mirrored into its own per-start cgroup.

    Order: active_generation first (the cgroup becomes unscoped, i.e. gen14 allow), then measured_exec rows.
    Never touches the source (manifest) cgroup or a cgroup other than the postboot unit's own (unless
    ARDA_POSTBOOT_CLEANUP_ANY_CGROUP=1). If the selector delete fails, measured rows are kept so the gate
    cannot deny its own remaining execs; the result reports the leak.
    """
    if not ledger or not ledger.get("cgroup_kernel_id"):
        return {"ok": True, "skipped": True, "reason": "nothing_mirrored"}
    cgroup_kernel_id = int(ledger["cgroup_kernel_id"])
    generation = int(ledger["generation"])
    cgroup_path = str(ledger.get("cgroup_path") or "")
    source = ledger.get("source_cgroup_kernel_id")
    if source is not None and int(source) == cgroup_kernel_id:
        return {"ok": True, "skipped": True, "reason": "current_cgroup_is_source_cgroup", "cgroup_kernel_id": cgroup_kernel_id}
    any_cgroup = str(os.environ.get("ARDA_POSTBOOT_CLEANUP_ANY_CGROUP", "0")).strip().lower() in {"1", "true", "yes", "on"}
    if not (cgroup_path.rstrip("/").endswith("/" + POSTBOOT_UNIT_CGROUP) or any_cgroup):
        return {
            "ok": False,
            "skipped": True,
            "reason": "not_postboot_unit_cgroup_rows_left",
            "cgroup_kernel_id": cgroup_kernel_id,
            "cgroup_path": cgroup_path,
        }
    result = {
        "ok": True,
        "cgroup_kernel_id": cgroup_kernel_id,
        "generation": generation,
        "active_generation_deleted": False,
        "measured_exec_deleted": [],
        "errors": [],
    }
    if ledger.get("active_generation_written"):
        try:
            service._delete_active_generation(cgroup_kernel_id)  # noqa: SLF001
            result["active_generation_deleted"] = True
        except Exception as error:
            result["errors"].append(f"active_generation:{error}")
            result["measured_exec_kept"] = "selector_delete_failed"
            result["ok"] = False
            return result
    # GEN15 fix v2: measured_exec rows are keyed by (cgroup, generation, inode, dev) of the file os.stat()
    # resolves, so the 12 tpm2 names (symlinks to /usr/bin/tpm2) are ONE row. Delete once per distinct row,
    # using the identity recorded at staging time; a path is used only while it still resolves to that row.
    result["measured_exec_absent"] = []
    result["measured_exec_aliases_skipped"] = []
    groups: dict = {}
    order: list = []
    staged_rows = ledger.get("staged_rows")
    if staged_rows is None:  # ledger written by fix v1: fall back to paths, identity unknown
        staged_rows = [{"path": p} for p in ledger.get("staged_paths") or []]
    for row in staged_rows:
        path = row.get("path")
        if row.get("inode") is not None and row.get("dev") is not None:
            ident = (int(row["inode"]), int(row["dev"]))
        else:
            ident = ("path", path)
        if ident not in groups:
            groups[ident] = []
            order.append(ident)
        groups[ident].append(path)
    for ident in reversed(order):
        paths = list(reversed(groups[ident]))
        outcome = None
        last_error = None
        for path in paths:
            if ident[0] != "path":
                try:
                    now = os.stat(path)
                    now_dev = ((os.major(now.st_dev) & 0xFFF) << 20) | (os.minor(now.st_dev) & 0xFFFFF)
                except OSError as error:
                    last_error = error
                    continue
                if (int(now.st_ino), int(now_dev)) != ident:
                    last_error = f"{path} no longer resolves to inode {ident[0]}"
                    continue
            try:
                service._delete_pinned_measured_exec(  # noqa: SLF001
                    cgroup_kernel_id=cgroup_kernel_id,
                    generation=generation,
                    path=path,
                )
                outcome = "deleted"
                result["measured_exec_deleted"].append(path)
                break
            except OSError as error:
                if error.errno == 2:  # ENOENT: the row is not there (never written, or already gone)
                    outcome = "absent"
                    result["measured_exec_absent"].append(path)
                    break
                last_error = error
            except Exception as error:
                last_error = error
        if outcome is None:
            result["errors"].append(
                f"measured_exec:{paths[-1] if paths else ident}:{last_error}"
            )
        elif len(paths) > 1:
            result["measured_exec_aliases_skipped"].extend(p for p in paths if p != path)
    result["ok"] = not result["errors"]
    return result
'''
EDITS = [
    ('''    active_record: dict | None,
    tool_paths: list[str],
) -> dict:
    if not active_record:
        return {"ok": False, "reason": "active_record_missing"}
    payload = active_record.get("payload") or {}
    generation = active_record.get("generation")
    if generation is None:
        return {"ok": False, "reason": "active_record_missing_generation"}
    current_cgroup_kernel_id = _current_cgroup_kernel_id()
    if current_cgroup_kernel_id is None or current_cgroup_kernel_id <= 0:
        return {"ok": False, "reason": "current_cgroup_kernel_id_unavailable"}
''', '''    active_record: dict | None,
    tool_paths: list[str],
    ledger: dict | None = None,
) -> dict:
    if not active_record:
        return {"ok": False, "reason": "active_record_missing"}
    payload = active_record.get("payload") or {}
    generation = active_record.get("generation")
    if generation is None:
        return {"ok": False, "reason": "active_record_missing_generation"}
    current_cgroup_kernel_id = _current_cgroup_kernel_id()
    if current_cgroup_kernel_id is None or current_cgroup_kernel_id <= 0:
        return {"ok": False, "reason": "current_cgroup_kernel_id_unavailable"}
    if ledger is not None:  # GEN15: record every row as it is written, for the finally: cleanup
        ledger.update(
            cgroup_kernel_id=int(current_cgroup_kernel_id),
            generation=int(generation),
            source_cgroup_kernel_id=payload.get("cgroup_kernel_id"),
            cgroup_path=_read_cgroup_path(),
            staged_paths=[],
            staged_rows=[],
            active_generation_written=False,
        )
''', 1),
    ('''        projected_exec_entries.append(
            service._stage_pinned_measured_exec(  # noqa: SLF001
                cgroup_kernel_id=int(current_cgroup_kernel_id),
                generation=int(generation),
                path=normalized,
            )
        )
        seen.add(normalized)
    active_pointer = service._project_active_generation(  # noqa: SLF001
        cgroup_kernel_id=int(current_cgroup_kernel_id),
        generation=int(generation),
    )
''', '''        staged_entry = service._stage_pinned_measured_exec(  # noqa: SLF001
            cgroup_kernel_id=int(current_cgroup_kernel_id),
            generation=int(generation),
            path=normalized,
        )
        projected_exec_entries.append(staged_entry)
        if ledger is not None:
            ledger["staged_paths"].append(normalized)
            # GEN15 fix v2: remember the map key identity the service used (os.stat follows symlinks)
            ledger.setdefault("staged_rows", []).append({
                "path": normalized,
                "inode": staged_entry.get("inode") if isinstance(staged_entry, dict) else None,
                "dev": staged_entry.get("dev") if isinstance(staged_entry, dict) else None,
            })
        seen.add(normalized)
    active_pointer = service._project_active_generation(  # noqa: SLF001
        cgroup_kernel_id=int(current_cgroup_kernel_id),
        generation=int(generation),
    )
    if ledger is not None:
        ledger["active_generation_written"] = True  # a failed update creates no row (BPF map update is atomic)
''', 1),
    ('''        "active_generation": active_pointer,
    }


def _post_to_verifier(''', '''        "active_generation": active_pointer,
    }
''' + CLEANUP + '''

def _post_to_verifier(''', 1),
    ('''            if bootstrap["ok"] and verifier_url and manifest_path is not None:
                attestation_context = {''', '''            current_cgroup_ledger: dict = {}
            current_cgroup_cleanup = None
            if bootstrap["ok"] and verifier_url and manifest_path is not None:
                attestation_context = {''', 1),
    ('''                    current_cgroup_projection = _mirror_active_generation_for_current_cgroup(
                        service,
                        active_record=latest,
                        tool_paths=harmonized_paths,
                    )''', '''                    current_cgroup_projection = _mirror_active_generation_for_current_cgroup(
                        service,
                        active_record=latest,
                        tool_paths=harmonized_paths,
                        ledger=current_cgroup_ledger,
                    )''', 1),
    ('''                                "error": str(error),
                                "context": attestation_context,
                            },
                            sort_keys=True,
                        ),
                        "verifier_url": verifier_url,
                    }

            diagnostics = {''', '''                                "error": str(error),
                                "context": attestation_context,
                            },
                            sort_keys=True,
                        ),
                        "verifier_url": verifier_url,
                    }
                finally:
                    # GEN15 gate-leak fix: always remove this run's own-cgroup rows (finish or fail).
                    current_cgroup_cleanup = _cleanup_current_cgroup_projection(service, current_cgroup_ledger)
                    attestation_context["current_cgroup_cleanup"] = current_cgroup_cleanup

            diagnostics = {''', 1),
    ('''                "live_attestation": attestation_result,
                "strict_verifier": strict_verifier,''', '''                "live_attestation": attestation_result,
                "current_cgroup_cleanup": current_cgroup_cleanup,
                "strict_verifier": strict_verifier,''', 1),
]


def apply(text):
    for old, new, n in EDITS:
        c = text.count(old)
        if c != n:
            raise SystemExit(f'gate drift: expected {n} x {old.strip()[:70]!r}, found {c}')
        text = text.replace(old, new)
    return text


def main():
    raw = RELEASE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != RELEASE_SHA256:
        raise SystemExit('release copy sha256 mismatch')
    patched = apply(raw.decode())
    diff = ''.join(difflib.unified_diff(raw.decode().splitlines(True), patched.splitlines(True),
                                        fromfile='a' + INSTALLED, tofile='b' + INSTALLED))
    if '--check' in sys.argv[1:]:
        ok = OUT.read_text() == patched and PATCH.read_text() == diff
        print('GATE_FIX_CHECK', 'OK' if ok else 'STALE'); return 0 if ok else 1
    OUT.write_text(patched); PATCH.write_text(diff)
    print('GATE_FIX_WRITTEN', hashlib.sha256(patched.encode()).hexdigest(), len(diff.splitlines()), 'diff lines')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
