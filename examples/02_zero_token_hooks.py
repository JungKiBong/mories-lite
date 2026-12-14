#!/usr/bin/env python3
"""0-Token Pull Event Hooks + SQL Consumer Filter Pushdown + Manual-Ack Crash Recovery Demo."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile

from mories_lite import EventHookStore
from mories_lite import hook_waiter


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="mories_hooks_demo_") as tmp:
        tmp_dir = Path(tmp)
        db_path = tmp_dir / "event_hooks.sqlite3"
        cursor_path = tmp_dir / "agent_b.cursor"
        store = EventHookStore(db_path)

        # Register a shared pull-only bus (0 plaintext allowed; HMAC-SHA256 signed)
        hk = store.register_hook(
            owner="demo-org",
            project="default",
            name="multi-agent-bus",
            event_types=["agent_handoff", "promoted"],
        )

        # Seed 60 noise events for other agents/types before 1 target handoff for agent-b
        for i in range(60):
            store.emit_event(
                owner="demo-org",
                project="default",
                event_type="agent_handoff",
                from_agent="agent-a",
                to_agent="agent-other",
                topic=f"noise-{i}",
                item_ids=[f"item-noise-{i}"],
            )
        store.emit_event(
            owner="demo-org",
            project="default",
            event_type="agent_handoff",
            from_agent="agent-a",
            to_agent="agent-b",
            topic="design-review-ready",
            item_ids=["item-spec-v2"],
        )

        # SQL consumer filter pushdown skips all 60 noise rows in O(log N) with zero watermark pollution
        polled = store.poll_events(
            owner="demo-org",
            project="default",
            hook_id=hk["hook_id"],
            after_seq=0,
            event_types=["agent_handoff"],
            to_agent="agent-b",
            limit=10,
        )
        print("SQL pushdown poll -> count:", polled["count"], "seq:", polled["events"][0]["seq"], "mac_verified:", polled["events"][0]["mac_verified"])

        # At-Least-Once delivery with --cursor-mode manual-ack:
        hook_waiter.main(["--cursor-file", str(cursor_path), "--ack-seq", "0"])
        print("\n[Waiter Run #1 — consumer crashes BEFORE ack]")
        rc1 = hook_waiter.main([
            "--mode", "sqlite",
            "--project", "default",
            "--db-path", str(db_path),
            "--hook-id", hk["hook_id"],
            "--from-agent", "agent-a",
            "--to-agent", "agent-b",
            "--cursor-file", str(cursor_path),
            "--cursor-mode", "manual-ack",
            "--once",
        ])
        print(f"Exit={rc1}, cursor on disk is STILL: {cursor_path.read_text().strip()}")

        print("\n[Waiter Run #2 — crash recovery re-delivers seq=61 cleanly]")
        rc2 = hook_waiter.main([
            "--mode", "sqlite",
            "--project", "default",
            "--db-path", str(db_path),
            "--hook-id", hk["hook_id"],
            "--from-agent", "agent-a",
            "--to-agent", "agent-b",
            "--cursor-file", str(cursor_path),
            "--cursor-mode", "manual-ack",
            "--once",
        ])
        print(f"Exit={rc2} (re-delivered without loss)")

        print("\n[Consumer commits ack atomically under flock]")
        hook_waiter.main(["--cursor-file", str(cursor_path), "--ack-seq", "61"])
        print("Cursor committed on disk:", cursor_path.read_text().strip())

        rc3 = hook_waiter.main([
            "--mode", "sqlite",
            "--project", "default",
            "--db-path", str(db_path),
            "--hook-id", hk["hook_id"],
            "--from-agent", "agent-a",
            "--to-agent", "agent-b",
            "--cursor-file", str(cursor_path),
            "--cursor-mode", "manual-ack",
            "--once",
        ])
        print(f"Waiter Run #3 after ack -> Exit={rc3} (1 = no duplicate delivery)")


if __name__ == "__main__":
    main()
