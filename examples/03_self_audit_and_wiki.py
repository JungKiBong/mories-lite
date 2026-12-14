#!/usr/bin/env python3
"""0-LLM Self-Auditing + Multi-Agent Conflict Resolution + Markdown Wiki View demo.

Runs with pure Python stdlib (zero Docker, zero API keys, zero LLM tokens).
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile

from mories_lite import (
    MoriesLiteStore,
    audit_store_conflicts,
    export_markdown_wiki,
    resolve_multi_agent_conflicts,
)


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="mories_lite_wiki_demo_") as tmp:
        db_path = Path(tmp) / "memory.db"
        wiki_dir = Path(tmp) / "wiki"

        store = MoriesLiteStore(db_path=db_path, local_ml_mode="off")
        try:
            # 1) Normal versioned update (SUPERSEDES) -> pruned from active truth & audit
            v1 = store.remember(
                "Auth service TLS timeout is 10s",
                memory_kind="decision",
                valid_time="2026-01-01T00:00:00Z",
                agent_id="architect",
            )
            store.remember(
                "Auth service TLS timeout is 30s",
                memory_kind="decision",
                valid_time="2026-02-01T00:00:00Z",
                agent_id="architect",
                supersedes_item_id=v1["item_id"],
            )

            # 2) Unlinked spec conflict on the SAME service (billing gateway :8080 vs :9443)
            c1 = store.remember(
                "Billing gateway listens on port 8080 in us-east-1",
                memory_kind="decision",
                valid_time="2026-03-01T00:00:00Z",
                agent_id="worker-a",
            )
            c2 = store.remember(
                "Billing gateway listens on port 9443 in us-east-1",
                memory_kind="decision",
                valid_time="2026-03-10T00:00:00Z",
                agent_id="coordinator",
            )

            # 3) Different service on a different port -> must NOT false-positive
            store.remember(
                "Graph database listens on port 7687 in us-east-1",
                memory_kind="fact",
                valid_time="2026-03-05T00:00:00Z",
                agent_id="architect",
            )

            # 4) Chronological episode log (kept out of active decisions)
            store.remember(
                "Deploy run #42 completed smoke test on port 8080 staging mirror",
                memory_kind="experience",
                valid_time="2026-03-08T00:00:00Z",
                agent_id="worker-a",
            )

            # 5) Out-of-band working_state checkpoint
            store.memory_index(
                action="upsert_synthesis",
                topic="billing-gateway-rollout",
                summary_markdown="Billing gateway cutover to TLS 1.3 on port 9443 is under coordinator verification.",
                working_state={
                    "current_state": "Port 9443 cutover pending explicit SUPERSEDES sign-off",
                    "blocked_paths": ["Legacy HTTP port 8080 proxy (502 timeouts)"],
                    "next_actions": ["Link SUPERSEDES from coordinator record to worker-a record"],
                },
                evidence_ids=[c2["item_id"]],
            )

            # 6) 0-LLM deterministic self-audit (non-destructive)
            audit = audit_store_conflicts(store, auto_link_contradicts=True)
            print("=== 1. 0-LLM Self-Audit (`dream_audit`) ===")
            print(json.dumps({
                "items_scanned": audit["items_scanned"],
                "superseded_excluded": audit["superseded_excluded"],
                "conflicts_found": audit["conflicts_found"],
                "auto_linked_count": audit["auto_linked_count"],
                "auto_mutated": audit["auto_mutated"],
                "llm_tokens_used": audit["llm_tokens_used"],
                "first_conflict": audit["conflicts"][0]["structural_conflict"] if audit["conflicts"] else None,
            }, indent=2))

            # 7) Multi-agent Fail-Closed conflict resolution (with protected anchor check)
            collab = resolve_multi_agent_conflicts(
                [
                    {
                        "item_id": c1["item_id"],
                        "agent_id": "worker-a",
                        "role": "worker",
                        "content": "Billing gateway listens on port 8080",
                        "valid_from": "2026-03-01T00:00:00Z",
                    },
                    {
                        "item_id": c2["item_id"],
                        "agent_id": "coordinator",
                        "role": "coordinator",
                        "content": "Billing gateway listens on port 9443",
                        "valid_from": "2026-03-10T00:00:00Z",
                        "evidence_ids": ["ev-deploy-9443"],
                    },
                ],
                policy="authority_weighted_quorum",
            )
            print("\n=== 2. Multi-Agent Resolution (`collab_conflict`) ===")
            print(json.dumps({
                "auto_mutated": collab["auto_mutated"],
                "conflicts_found": collab["conflicts_found"],
                "recommended_action": collab["proposals"][0]["recommended_action"],
                "winner_item_id": collab["proposals"][0]["winner_item_id"],
                "handoff_keys": sorted(collab["handoff_payloads"][0].keys()),
            }, indent=2))

            # 8) Render SQLite SoR -> Human-Readable Markdown Wiki View
            wiki = export_markdown_wiki(store, wiki_dir, include_superseded=True)
            print("\n=== 3. Markdown Wiki View (`wiki_export`) ===")
            print(json.dumps(wiki, indent=2))
            print("\n--- INDEX.md preview ---")
            print((wiki_dir / "INDEX.md").read_text(encoding="utf-8"))
        finally:
            store.close()


if __name__ == "__main__":
    main()
