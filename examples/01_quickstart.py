#!/usr/bin/env python3
"""30-second Mories Lite quickstart (Zero Docker, Zero API keys, Pure Stdlib + SQLite WAL).

Demonstrates the 4 core design invariants of an Agent Memory System of Record:
  1. 4-Way Separation: Canonical Memory (`decision`/`fact`), Episode (`experience`),
     Knowledge Base (`corpus` lane), and Out-of-Band Agent State (`working_state` JSON).
  2. Bi-Temporal Belief Revision: `SUPERSEDES` active-edge pruning + `as_of` time travel.
  3. Anti-Pink-Elephant Retrieval: rejects negative/exclusion clauses in queries; keeps
     `blocked_paths` strictly out-of-band in `working_state`.
  4. Fail-Closed Grounding (`certify`): rejects ungrounded, superseded, or contradicted claims.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import time

from mories_lite import MoriesLiteStore


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="mories_lite_demo_") as tmp:
        db_path = Path(tmp) / "mories_lite.db"
        store = MoriesLiteStore(db_path=db_path, local_ml_mode="off")
        try:
            print("=== 1. Bi-Temporal Belief Revision (SUPERSEDES) ===")
            v1 = store.remember(
                "[Service:Billing] Production API listens on port 8080 with legacy TLS 1.2.",
                memory_kind="decision",
                valid_time="2026-01-10T00:00:00Z",
            )
            snapshot_t1 = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            time.sleep(0.005)
            v2 = store.remember(
                "[Service:Billing] Production API listens on port 9443 with mandatory TLS 1.3 and mTLS.",
                memory_kind="decision",
                valid_time="2026-03-01T00:00:00Z",
                supersedes_item_id=v1["item_id"],
            )
            print(f"Stored v1={v1['item_id']} -> superseded by v2={v2['item_id']}")

            # Active recall with C3 pruning automatically hides v1 and returns only v2
            active = store.recall("Billing production API port TLS", c3_mode="prune", limit=5)
            print("Active recall (c3_mode='prune'):")
            for it in active["items"]:
                print(f"  - [{it['item_id']}] {it['content']}")

            # Point-in-time historical recall (`as_of=snapshot_t1`) still sees v1 truthfully
            hist = store.recall("Billing production API port", as_of=snapshot_t1, limit=5)
            print(f"Historical recall (as_of={snapshot_t1}):")
            for it in hist["items"]:
                print(f"  - [{it['item_id']}] {it['content']}")

            print("\n=== 2. Out-of-Band Agent State vs Anti-Pink-Elephant Retrieval ===")
            store.memory_index(
                action="upsert_synthesis",
                topic="billing_migration",
                summary_markdown="Billing API migrated to port 9443 with TLS 1.3 mTLS.",
                working_state={
                    "current_state": "canary_rollout_50pct",
                    "blocked_paths": ["port 8080", "TLS 1.2 fallback"],
                    "next_actions": ["complete_100pct_cutover"],
                },
                evidence_ids=[v2["item_id"]],
            )
            reflected = store.memory_index(action="reflect", topic="billing_migration")
            print("Reflected out-of-band working_state:", json.dumps(reflected["working_state"]))

            # Negative query is rejected fail-closed so blocked paths never leak into top-1 recall
            bad_query = store.recall("Billing API port avoid port 8080 TLS 1.2", c3_mode="prune")
            print(f"Negative-clause query rejected? ok={bad_query['ok']} error={bad_query.get('error')}")

            print("\n=== 3. Fail-Closed Certification (No Guessing on Superseded/Empty Evidence) ===")
            cert_superseded = store.certify(
                "Which port does Billing API use?",
                [{"text": "Billing API uses port 8080.", "evidence_ids": [v1["item_id"]]}],
            )
            cert_empty = store.certify(
                "Which port does Billing API use?",
                [{"text": "Billing API uses port 9443.", "evidence_ids": []}],
            )
            print("Citing superseded v1 -> certified:", cert_superseded["certified"], cert_superseded.get("calibration_status"))
            print("Citing empty evidence -> certified:", cert_empty["certified"], cert_empty.get("calibration_status"))
        finally:
            store.close()


if __name__ == "__main__":
    main()
