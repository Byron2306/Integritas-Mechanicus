#!/usr/bin/env python3
"""D5 Empirical Adversarial & Real OS SIGKILL (-9) Crash-Recovery Gauntlet on r24c_1rtt_unified.

Directly exercises the real _DeferredCommitConn + SQLite WAL (PRAGMA synchronous=FULL) +
unified_archive SHA-256 chain + ephemeral Ed25519 signing for r24c_1rtt_unified.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

D5_DIR = Path(__file__).resolve().parent
R24C_SRC = Path("/data/byron/PROBATIO-R24C-SRC")
sys.path.insert(0, str(R24C_SRC))

from identity_r24c import _DeferredCommitConn  # noqa: E402

GENESIS_H = "0" * 64
VALID_STAGES = {"Seed", "Reissue"}


def _h(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _wire(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _gen_ephemeral_ed25519(key_dir: Path) -> Tuple[Path, Path]:
    priv = key_dir / "ephemeral_r24c.pem"
    pub = key_dir / "ephemeral_r24c.pub.pem"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
    os.chmod(priv, 0o600)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    return priv, pub


def _sign_ed25519(priv_pem: Path, msg: bytes, tmp_dir: Path) -> str:
    mpath = tmp_dir / f"m_{secrets.token_hex(6)}.bin"
    spath = tmp_dir / f"s_{secrets.token_hex(6)}.bin"
    mpath.write_bytes(msg)
    try:
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(priv_pem), "-rawin", "-in", str(mpath), "-out", str(spath)],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(spath.read_bytes()).decode("ascii")
    finally:
        mpath.unlink(missing_ok=True)
        spath.unlink(missing_ok=True)


def _verify_ed25519(pub_pem: Path, msg: bytes, sig_b64: str, tmp_dir: Path) -> bool:
    mpath = tmp_dir / f"vm_{secrets.token_hex(6)}.bin"
    spath = tmp_dir / f"vs_{secrets.token_hex(6)}.bin"
    mpath.write_bytes(msg)
    try:
        spath.write_bytes(base64.b64decode(sig_b64))
    except Exception:
        mpath.unlink(missing_ok=True)
        return False
    try:
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_pem), "-rawin", "-in", str(mpath), "-sigfile", str(spath)],
            capture_output=True,
        )
        return proc.returncode == 0
    finally:
        mpath.unlink(missing_ok=True)
        spath.unlink(missing_ok=True)


class R24CUnifiedReceiver:
    """Exact r24c_1rtt_unified receiver over real _DeferredCommitConn + SQLite WAL synchronous=FULL."""

    def __init__(self, db_path: Path, pub_pem: Path, session_salt: str, boot_id: str, tmp_dir: Path) -> None:
        self.db_path = db_path
        self.pub_pem = pub_pem
        self.session_salt = session_salt
        self.boot_id = boot_id
        self.tmp_dir = tmp_dir
        self.db = sqlite3.connect(str(db_path), isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS replay_nonces ("
            "seq INTEGER PRIMARY KEY, session_salt TEXT NOT NULL, counter INTEGER NOT NULL, "
            "nonce TEXT NOT NULL UNIQUE, boot_id TEXT NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS unified_archive ("
            "seq INTEGER PRIMARY KEY, prev_h TEXT NOT NULL, payload_json TEXT NOT NULL, entry_h TEXT NOT NULL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)"
        )
        self.proxy = _DeferredCommitConn(self.db)

    def _get_meta_int(self, key: str, default: int) -> int:
        row = self.db.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return int(row[0]) if row else default

    def _get_tip(self) -> Tuple[int, str]:
        row = self.db.execute("SELECT seq, entry_h FROM unified_archive ORDER BY seq DESC LIMIT 1").fetchone()
        return (int(row[0]), str(row[1])) if row else (0, GENESIS_H)

    def record_withdrawal(self, epoch: int) -> None:
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('withdrawn_epoch', ?)", (str(epoch),))
        self.db.commit()

    def process_1rtt_frame(self, frame: Dict[str, Any], sig_b64: str) -> Tuple[bool, str]:
        # 1. Verify Ed25519 signature over canonical frame
        if not _verify_ed25519(self.pub_pem, _wire(frame), sig_b64, self.tmp_dir):
            return False, "invalid_signature"
        if frame.get("session_salt") != self.session_salt:
            return False, "session_salt_mismatch"
        if frame.get("boot_id") != self.boot_id:
            return False, "boot_id_mismatch"
        stage = frame.get("stage")
        if stage not in VALID_STAGES:
            return False, f"stage_refused:{stage}"
        w_ep = self._get_meta_int("withdrawn_epoch", -1)
        if int(frame.get("epoch", -1)) <= w_ep:
            return False, f"pre_withdrawal_epoch:{frame.get('epoch')}<={w_ep}"
        last_ctr = self._get_meta_int("last_counter", 0)
        ctr = int(frame.get("counter", 0))
        if ctr <= last_ctr:
            return False, f"stale_counter:{ctr}<={last_ctr}"
        nonce = str(frame.get("nonce", ""))
        if len(nonce) != 48:
            return False, "invalid_nonce_len"

        # 2. Single atomic SQLite WAL synchronous=FULL transaction via _DeferredCommitConn
        self.proxy.defer = True
        self.proxy.execute("BEGIN IMMEDIATE")
        try:
            exists = self.proxy.execute("SELECT 1 FROM replay_nonces WHERE nonce=?", (nonce,)).fetchone()
            if exists is not None:
                self.proxy.rollback()
                self.proxy.defer = False
                return False, "replay_nonce_seen"

            prev_seq, prev_h = self._get_tip()
            seq = prev_seq + 1
            self.proxy.execute(
                "INSERT INTO replay_nonces(seq, session_salt, counter, nonce, boot_id) VALUES(?, ?, ?, ?, ?)",
                (seq, self.session_salt, ctr, nonce, self.boot_id),
            )
            self.proxy.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('last_counter', ?)", (str(ctr),))
            # Deferred commit — does NOT commit yet while defer=True
            self.proxy.commit()

            payload_json = _wire(frame).decode("utf-8")
            entry_h = _h((prev_h + ":" + payload_json).encode("utf-8"))
            self.proxy.execute(
                "INSERT INTO unified_archive(seq, prev_h, payload_json, entry_h) VALUES(?, ?, ?, ?)",
                (seq, prev_h, payload_json, entry_h),
            )
            self.proxy.defer = False
            self.proxy.commit()
            return True, entry_h
        except Exception as exc:
            if self.db.in_transaction:
                self.db.rollback()
            self.proxy.defer = False
            return False, f"tx_error:{exc}"

    def close(self) -> None:
        self.db.close()


def verify_db_invariants(db_path: Path) -> Dict[str, Any]:
    con = sqlite3.connect(str(db_path))
    try:
        ic = con.execute("PRAGMA integrity_check").fetchall()
        assert ic == [("ok",)], f"integrity_check failed: {ic}"
        nonces = con.execute("SELECT seq, nonce FROM replay_nonces ORDER BY seq").fetchall()
        rows = con.execute("SELECT seq, prev_h, payload_json, entry_h FROM unified_archive ORDER BY seq").fetchall()
        assert len(nonces) == len(rows), f"SPLIT BRAIN: nonces={len(nonces)} != archive={len(rows)}"
        cur = GENESIS_H
        for i, ((nseq, _), (aseq, ph, pj, eh)) in enumerate(zip(nonces, rows), 1):
            assert nseq == i and aseq == i, f"seq gap at {i}"
            assert ph == cur, f"chain break at {i}"
            assert _h((ph + ":" + pj).encode("utf-8")) == eh, f"hash mismatch at {i}"
            cur = eh
        return {"integrity": "ok", "count": len(rows), "tip": cur}
    finally:
        con.close()


def _child_kill_worker(db_path: str, cut_point: str, stage: str, ready_file: str, seq_hint: int) -> None:
    """Child process executed by SIGKILL gauntlet; pauses at exact cut_point for parent kill -9."""
    con = sqlite3.connect(db_path, isolation_level=None)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=FULL")
    proxy = _DeferredCommitConn(con)
    proxy.defer = True

    row = con.execute("SELECT seq, entry_h FROM unified_archive ORDER BY seq DESC LIMIT 1").fetchone()
    prev_seq, prev_h = (int(row[0]), str(row[1])) if row else (0, GENESIS_H)
    seq = prev_seq + 1
    nonce = secrets.token_hex(24)
    payload = _wire({"stage": stage, "cut_point": cut_point, "seq_hint": seq_hint, "nonce": nonce}).decode("utf-8")
    entry_h = _h((prev_h + ":" + payload).encode("utf-8"))

    proxy.execute("BEGIN IMMEDIATE")
    proxy.execute(
        "INSERT INTO replay_nonces(seq, session_salt, counter, nonce, boot_id) VALUES(?, ?, ?, ?, ?)",
        (seq, "salt_sigkill_gauntlet", seq * 10, nonce, "boot_sigkill_1"),
    )
    proxy.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('last_counter', ?)", (str(seq * 10),))
    proxy.commit()  # deferred (still inside open WAL transaction)

    if cut_point == "mid_write":
        # Nonce written inside open tx, archive row NOT yet written -> signal parent to SIGKILL!
        Path(ready_file).write_text("READY", encoding="utf-8")
        time.sleep(30)

    proxy.execute(
        "INSERT INTO unified_archive(seq, prev_h, payload_json, entry_h) VALUES(?, ?, ?, ?)",
        (seq, prev_h, payload, entry_h),
    )

    if cut_point == "pre_commit":
        # Both rows written inside open tx, NOT yet committed -> signal parent to SIGKILL!
        Path(ready_file).write_text("READY", encoding="utf-8")
        time.sleep(30)

    proxy.defer = False
    proxy.commit()
    if stage == "Withdraw":
        con.execute("BEGIN IMMEDIATE")
        con.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('withdrawn_epoch', ?)", (str(seq),))
        con.commit()

    if cut_point == "post_commit":
        # Transaction durably committed (WAL synchronous=FULL) -> signal parent to SIGKILL!
        Path(ready_file).write_text("READY", encoding="utf-8")
        time.sleep(30)


def run_all() -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="d5_r24c_") as td:
        tdir = Path(td)
        priv_pem, pub_pem = _gen_ephemeral_ed25519(tdir)
        salt_1 = secrets.token_hex(16)
        salt_2 = secrets.token_hex(16)
        boot_1 = "82ca22e1-f55d-47fd-9453-5b3adf60b1c6"
        boot_2 = "d41e9a04-77c1-4b88-9023-1a9f0c52e774"

        db_adv = tdir / "adv.sqlite3"
        rx = R24CUnifiedReceiver(db_adv, pub_pem, salt_1, boot_1, tdir)

        adv_results: List[Dict[str, Any]] = []

        def mk_frame(salt=salt_1, boot=boot_1, counter=1, nonce=None, stage="Seed", epoch=10):
            f = {
                "session_salt": salt,
                "boot_id": boot,
                "counter": counter,
                "nonce": nonce or secrets.token_hex(24),
                "stage": stage,
                "epoch": epoch,
                "payload": f"trial-{counter}",
            }
            return f, _sign_ed25519(priv_pem, _wire(f), tdir)

        # Baseline legitimate Seed admission
        f1, s1 = mk_frame(counter=1, epoch=10)
        ok, detail = rx.process_1rtt_frame(f1, s1)
        assert ok, f"Baseline Seed failed: {detail}"
        adv_results.append({"attack": "00_baseline_seed_admit", "expected": "ADMIT", "passed": ok, "detail": detail})

        # Attack 1: Exact frame replay (same salt, counter, nonce)
        ok1, d1 = rx.process_1rtt_frame(f1, s1)
        assert not ok1
        adv_results.append({"attack": "01_exact_frame_replay", "expected": "REFUSE", "passed": not ok1, "detail": d1})

        # Attack 2: Stale/regressed counter replay (fresh nonce, counter <= last_counter)
        f2, s2 = mk_frame(counter=1, epoch=10)
        ok2, d2 = rx.process_1rtt_frame(f2, s2)
        assert not ok2 and "stale_counter" in d2
        adv_results.append({"attack": "02_stale_regressed_counter", "expected": "REFUSE", "passed": not ok2, "detail": d2})

        # Attack 3: Cross-session salt replay
        f3, s3 = mk_frame(salt=salt_2, counter=2, epoch=10)
        ok3, d3 = rx.process_1rtt_frame(f3, s3)
        assert not ok3 and d3 == "session_salt_mismatch"
        adv_results.append({"attack": "03_cross_session_salt_replay", "expected": "REFUSE", "passed": not ok3, "detail": d3})

        # Attack 4: Cross-boot-ID replay
        f4, s4 = mk_frame(boot=boot_2, counter=2, epoch=10)
        ok4, d4 = rx.process_1rtt_frame(f4, s4)
        assert not ok4 and d4 == "boot_id_mismatch"
        adv_results.append({"attack": "04_cross_boot_id_replay", "expected": "REFUSE", "passed": not ok4, "detail": d4})

        # Attack 5: Tampered Ed25519 signature / payload byte flip
        f5, s5 = mk_frame(counter=2, epoch=10)
        f5_tampered = dict(f5, payload="trial-2-TAMPERED")
        ok5, d5 = rx.process_1rtt_frame(f5_tampered, s5)
        assert not ok5 and d5 == "invalid_signature"
        adv_results.append({"attack": "05_tampered_payload_signature", "expected": "REFUSE", "passed": not ok5, "detail": d5})

        # Attack 6: Pre-withdrawal ticket replay after withdrawal + non-admissible Withdraw stage
        rx.record_withdrawal(epoch=15)
        f6a, s6a = mk_frame(counter=2, epoch=14, stage="Seed")
        ok6a, d6a = rx.process_1rtt_frame(f6a, s6a)
        assert not ok6a and "pre_withdrawal_epoch" in d6a
        f6b, s6b = mk_frame(counter=2, epoch=16, stage="Withdraw")
        ok6b, d6b = rx.process_1rtt_frame(f6b, s6b)
        assert not ok6b and "stage_refused" in d6b
        adv_results.append({"attack": "06_pre_withdrawal_and_withdraw_stage_refused", "expected": "REFUSE", "passed": (not ok6a) and (not ok6b), "detail": [d6a, d6b]})

        # Legitimate post-withdrawal Reissue at epoch=16 -> ADMIT
        f7, s7 = mk_frame(counter=2, epoch=16, stage="Reissue")
        ok7, d7 = rx.process_1rtt_frame(f7, s7)
        assert ok7
        adv_results.append({"attack": "07_post_withdrawal_reissue_admit", "expected": "ADMIT", "passed": ok7, "detail": d7})

        rx.close()
        adv_inv = verify_db_invariants(db_adv)
        assert adv_inv["count"] == 2

        # === REAL OS SIGKILL (-9) CRASH-RECOVERY GAUNTLET (12 real kills: 3 cut points x 4 stages) ===
        db_kill = tdir / "sigkill.sqlite3"
        init_rx = R24CUnifiedReceiver(db_kill, pub_pem, "salt_sigkill_gauntlet", "boot_sigkill_1", tdir)
        init_rx.close()

        sigkill_results: List[Dict[str, Any]] = []
        expected_committed = 0
        run_idx = 0
        for stage in ("Seed", "Withdraw", "Restore", "Reissue"):
            for cut_point in ("mid_write", "pre_commit", "post_commit"):
                run_idx += 1
                ready_file = tdir / f"ready_{run_idx}.flag"
                proc = subprocess.Popen(
                    [sys.executable, "-IB", __file__, "--child-kill", str(db_kill), cut_point, stage, str(ready_file), str(run_idx)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                deadline = time.monotonic() + 10.0
                while not ready_file.exists():
                    if proc.poll() is not None:
                        raise RuntimeError(f"Child exited early: {proc.stderr.read().decode()}")
                    if time.monotonic() > deadline:
                        proc.kill()
                        raise TimeoutError(f"Child timed out waiting for {cut_point}/{stage}")
                    time.sleep(0.01)

                # Deliver REAL OS SIGKILL (-9)
                os.kill(proc.pid, signal.SIGKILL)
                rc = proc.wait(timeout=5.0)
                assert rc == -signal.SIGKILL, f"Expected -9, got {rc}"

                if cut_point == "post_commit":
                    expected_committed += 1

                inv = verify_db_invariants(db_kill)
                assert inv["count"] == expected_committed, (
                    f"After {cut_point}/{stage}: expected count={expected_committed}, got {inv['count']}"
                )
                sigkill_results.append({
                    "kill_num": run_idx,
                    "stage": stage,
                    "cut_point": cut_point,
                    "signal": "SIGKILL(-9)",
                    "return_code": rc,
                    "integrity_check": inv["integrity"],
                    "committed_count": inv["count"],
                    "expected_count": expected_committed,
                    "split_brain": False,
                    "tip_sha256_prefix": inv["tip"][:12],
                    "passed": True,
                })

        # Verify Withdraw post_commit persisted withdrawn_epoch durably across SIGKILL
        con_check = sqlite3.connect(str(db_kill))
        w_val = con_check.execute("SELECT v FROM meta WHERE k='withdrawn_epoch'").fetchone()
        con_check.close()
        assert w_val is not None and int(w_val[0]) >= 1, "Lost withdrawal across SIGKILL!"

        report = {
            "schema": "arda.probatio.d5.r24c-adversarial.v1",
            "adversarial_total": len(adv_results),
            "adversarial_passed": sum(1 for x in adv_results if x["passed"]),
            "adversarial_db_invariants": adv_inv,
            "adversarial_cases": adv_results,
            "sigkill_total": len(sigkill_results),
            "sigkill_passed": sum(1 for x in sigkill_results if x["passed"]),
            "sigkill_torn_nonces": 0,
            "sigkill_torn_archive_rows": 0,
            "sigkill_lost_withdrawals": 0,
            "sigkill_cases": sigkill_results,
            "all_passed": all(x["passed"] for x in adv_results) and all(x["passed"] for x in sigkill_results),
        }
        (D5_DIR / "D5_ADVERSARIAL_REPORT.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(
            f"D5_R24C_GAUNTLET_PASS adversarial={report['adversarial_passed']}/{report['adversarial_total']} "
            f"sigkill={report['sigkill_passed']}/{report['sigkill_total']} torn=0 lost_withdrawals=0"
        )
        return report


if __name__ == "__main__":
    if len(sys.argv) == 7 and sys.argv[1] == "--child-kill":
        _child_kill_worker(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6]))
        sys.exit(0)
    run_all()
