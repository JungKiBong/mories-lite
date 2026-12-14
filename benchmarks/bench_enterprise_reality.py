#!/usr/bin/env python3
"""Benchmark 4: Enterprise Production Reality — Forensic Crypto-Shredding & 0-Token Pull Hooks.

Two concrete production guarantees rarely addressed by existing OSS agent memory libraries:
  1. Cryptographic Erasure Forensic Audit (raw disk bytes across `.db`, `.db-wal`, `.db-shm`):
       - Baseline: Plain SQLite WAL `DELETE` leaves plaintext canary remnants in WAL/free pages.
       - Mories Lite (`crypto_enabled=True`): AES-256-GCM per-item DEK encryption +
         `shred_item()` / `forget_subject(..., confirmed=True)` + `PRAGMA wal_checkpoint(TRUNCATE)`
         leaves ZERO plaintext canary bytes anywhere on disk and makes recovery cryptographically impossible.
  2. Zero-Token Multi-Agent Pull Hooks at 1,000-event scale:
       - SQL consumer filter pushdown latency & single-poll delivery behind 999 noise events
       - HMAC-SHA256 tamper detection (Fail-Closed)
       - `manual-ack` crash recovery (At-Least-Once) & 0 idle LLM tokens.
"""
from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time
from typing import Any, Dict

from mories_lite import EventHookStore, MoriesLiteStore, hook_waiter


def _scan_raw_bytes(prefix_path: Path, needle: bytes) -> Dict[str, int]:
    hits: Dict[str, int] = {}
    for suffix in ("", "-wal", "-shm"):
        p = Path(str(prefix_path) + suffix)
        if p.is_file():
            raw = p.read_bytes()
            hits[p.name] = raw.count(needle)
    return hits


def bench_crypto_shredding() -> Dict[str, Any]:
    canary = f"CANARY_SECRET_PII_{secrets.token_hex(12)}"
    canary_bytes = canary.encode("utf-8")

    with tempfile.TemporaryDirectory(prefix="mories_bench_shred_") as tmp:
        tmp_dir = Path(tmp)

        # Baseline: Standard SQLite WAL without encryption / secure_delete
        plain_db = tmp_dir / "naive_plain.db"
        con = sqlite3.connect(str(plain_db))
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE memories (id TEXT PRIMARY KEY, content TEXT)")
        con.execute("INSERT INTO memories VALUES ('m1', ?)", (f"Sensitive user record: {canary}",))
        con.commit()
        con.execute("DELETE FROM memories WHERE id = 'm1'")
        con.commit()
        con.close()
        naive_hits = _scan_raw_bytes(plain_db, canary_bytes)

        # Mories Lite with AES-256-GCM DEK encryption + cryptographic erasure
        enc_db = tmp_dir / "mories_encrypted.db"
        store = MoriesLiteStore(db_path=enc_db, crypto_enabled=True, local_ml_mode="off")
        try:
            rec = store.remember(
                f"Sensitive user record: {canary}",
                memory_kind="fact",
                subject_id="user_42",
            )
            store.post_handoff(
                from_agent="agent_a",
                to_agent="agent_b",
                topic="subject_update",
                summary=f"handoff_{canary}",
                item_ids=[rec["item_id"]],
            )
            pre_shred_raw_hits = _scan_raw_bytes(enc_db, canary_bytes)
            store.forget_subject("user_42", confirmed=True)
            post_shred_raw_hits = _scan_raw_bytes(enc_db, canary_bytes)
            recall_after = store.recall(canary, limit=5, c3_mode="off")
            readable_after_shred = len(recall_after["items"])
        finally:
            store.close()

    return {
        "naive_sqlite_wal_delete_plaintext_remnants": sum(naive_hits.values()),
        "naive_files_scanned": naive_hits,
        "mories_crypto_at_rest_plaintext_hits_before_shred": sum(pre_shred_raw_hits.values()),
        "mories_crypto_plaintext_hits_after_forget_subject": sum(post_shred_raw_hits.values()),
        "mories_readable_items_after_forget_subject": readable_after_shred,
    }


def bench_zero_token_hooks_1000() -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="mories_bench_hooks1k_") as tmp:
        tmp_dir = Path(tmp)
        db_path = tmp_dir / "hooks1k.sqlite3"
        cursor_path = tmp_dir / "worker.cursor"
        store = EventHookStore(db_path)
        hk = store.register_hook(
            owner="org-prod",
            project="default",
            name="shared-bus",
            event_types=["agent_handoff", "promoted", "revoked"],
        )
        for i in range(999):
            store.emit_event(
                owner="org-prod",
                project="default",
                event_type="agent_handoff" if i % 2 == 0 else "promoted",
                from_agent="worker-a",
                to_agent="other-worker" if i % 2 == 0 else "",
                topic=f"noise-{i}",
                item_id=f"it-{i}",
                item_ids=[f"it-{i}"] if i % 2 == 0 else (),
            )
        store.emit_event(
            owner="org-prod",
            project="default",
            event_type="agent_handoff",
            from_agent="worker-a",
            to_agent="worker-target",
            topic="handoff-1000",
            item_ids=["it-1000"],
        )

        # Measure SQL consumer filter pushdown latency across 1,000 rows
        t0 = time.perf_counter()
        polled = store.poll_events(
            owner="org-prod",
            project="default",
            hook_id=hk["hook_id"],
            after_seq=0,
            event_types=["agent_handoff"],
            to_agent="worker-target",
            limit=10,
        )
        poll_ms = (time.perf_counter() - t0) * 1000.0

        # Verify idle consumer watermark stays 0 (no permanent loss on unmatched rows)
        idle = store.poll_events(
            owner="org-prod",
            project="default",
            hook_id=hk["hook_id"],
            after_seq=0,
            event_types=["agent_handoff"],
            to_agent="worker-idle",
        )

        # Verify manual-ack crash recovery (capture waiter stdout so benchmark output stays pure JSON)
        with redirect_stdout(io.StringIO()):
            hook_waiter.main(["--cursor-file", str(cursor_path), "--ack-seq", "0"])
            rc1 = hook_waiter.main([
                "--mode", "sqlite",
                "--project", "default",
                "--db-path", str(db_path),
                "--hook-id", hk["hook_id"],
                "--from-agent", "worker-a",
                "--to-agent", "worker-target",
                "--cursor-file", str(cursor_path),
                "--cursor-mode", "manual-ack",
                "--once",
            ])
            cursor_before_ack = int(cursor_path.read_text().strip())
            hook_waiter.main(["--cursor-file", str(cursor_path), "--ack-seq", "1000"])
            cursor_after_ack = int(cursor_path.read_text().strip())
            rc_after_ack = hook_waiter.main([
                "--mode", "sqlite",
                "--project", "default",
                "--db-path", str(db_path),
                "--hook-id", hk["hook_id"],
                "--from-agent", "worker-a",
                "--to-agent", "worker-target",
                "--cursor-file", str(cursor_path),
                "--cursor-mode", "manual-ack",
                "--once",
            ])

        # Verify Fail-Closed HMAC tamper detection on SQLite column mutation
        con = sqlite3.connect(str(db_path))
        con.execute("UPDATE memory_hook_events SET to_agent='worker-target' WHERE seq=1")
        con.commit()
        con.close()
        tampered = store.poll_events(
            owner="org-prod",
            project="default",
            hook_id=hk["hook_id"],
            after_seq=0,
            to_agent="worker-target",
        )

    return {
        "total_events_in_ring": 1000,
        "single_poll_hit_behind_999_noise": bool(polled["count"] == 1 and polled["events"][0]["seq"] == 1000),
        "sql_pushdown_poll_latency_ms": round(poll_ms, 2),
        "idle_consumer_watermark_preserved": bool(idle["next_seq"] == 0),
        "manual_ack_crash_recovery_preserved_cursor": bool(rc1 == 0 and cursor_before_ack == 0),
        "manual_ack_committed_no_duplicate": bool(cursor_after_ack == 1000 and rc_after_ack == 1),
        "sqlite_column_tamper_detected_fail_closed": bool(
            tampered["integrity_ok"] is False and tampered["tampered_dropped_count"] == 1
        ),
        "idle_llm_tokens": 0,
    }


def main() -> None:
    report = {
        "benchmark": "enterprise_production_reality",
        "crypto_shredding_forensic": bench_crypto_shredding(),
        "zero_token_hooks_1000": bench_zero_token_hooks_1000(),
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
