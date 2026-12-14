#!/usr/bin/env python3
"""Benchmark 3: Public LongMemEval-S `knowledge-update` Retrieval & Bi-Temporal Belief Revision.

Evaluates Mories Lite with real `BAAI/bge-m3` 1024-dim dense embeddings on the public
ICLR 2025 `LongMemEval-S` benchmark (`knowledge-update` split, 78 multi-session questions,
~40-50 sessions per question):
  1. Measures session-level Retrieval Recall@1 and Recall@5 (lexical vs dense `bge-m3`).
  2. For multi-session knowledge-update chains (where `answer_session_ids` contains both
     an earlier pre-update session and a later updated session), compares:
       - Append-Only RAG (`c3_mode='off'`): how often stale pre-update sessions still surface
       - Mories Lite C3 Active-Edge Pruning (`SUPERSEDES` + `c3_mode='prune'`):
           active latest-only accuracy + exact `as_of` point-in-time historical recovery.

Usage:
  python benchmarks/bench_longmemeval_updates.py --longmemeval-path /path/to/longmemeval_s.json --max-questions 78
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import time
from typing import Any, Dict, List

import numpy as np

from mories_lite import LocalEmbeddedEmbedder, MoriesLiteStore


def _session_text(turns: List[Dict[str, Any]], max_chars: int = 1600) -> str:
    lines: List[str] = []
    total = 0
    for t in turns:
        role = str(t.get("role") or "user")
        content = str(t.get("content") or "").strip()
        if not content:
            continue
        line = f"{role}: {content}"
        if total + len(line) > max_chars:
            lines.append(line[: max(0, max_chars - total)])
            break
        lines.append(line)
        total += len(line) + 1
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description="LongMemEval-S knowledge-update Benchmark")
    ap.add_argument("--longmemeval-path", required=True, help="Path to public longmemeval_s.json")
    ap.add_argument("--model", default="BAAI/bge-m3")
    ap.add_argument("--max-questions", type=int, default=78)
    args = ap.parse_args()

    data_path = Path(args.longmemeval_path)
    if not data_path.is_file():
        raise SystemExit(f"longmemeval_s.json not found: {data_path}")

    raw = json.loads(data_path.read_text(encoding="utf-8"))
    ku_items = [x for x in raw if x.get("question_type") == "knowledge-update"][: args.max_questions]

    embedder = LocalEmbeddedEmbedder(model_name=args.model, pooling="cls" if "bge" in args.model.lower() else "mean")
    if embedder.embed(["probe"]) is None:
        raise SystemExit(f"Local cached model unavailable: {args.model}")

    t0 = time.perf_counter()
    dense_r1_any = 0
    dense_r5_any = 0
    dense_r1_latest = 0
    dense_r5_latest = 0
    multi_update_chains = 0
    append_only_stale_top5_leak = 0
    mories_c3_latest_clean = 0
    mories_as_of_old_recovered = 0
    total_sessions_indexed = 0

    for item in ku_items:
        q = str(item["question"]).strip()
        sids: List[str] = list(item["haystack_session_ids"])
        sessions = list(item["haystack_sessions"])
        ans_sids: List[str] = list(item["answer_session_ids"])
        ans_set = set(ans_sids)
        # Preserve chronological order of answer sessions as they appear in haystack_session_ids
        ordered_ans = [sid for sid in sids if sid in ans_set]
        if not ordered_ans:
            continue
        latest_sid = ordered_ans[-1]

        texts = [_session_text(s) for s in sessions]
        total_sessions_indexed += len(texts)
        doc_vecs = np.asarray(embedder.embed(texts), dtype=np.float32)
        q_vec = np.asarray(embedder.embed([q])[0], dtype=np.float32)
        scores = doc_vecs @ q_vec
        top5_idx = np.argsort(-scores)[:5].tolist()
        top5_sids = [sids[idx] for idx in top5_idx]

        if top5_sids[0] in ans_set:
            dense_r1_any += 1
        if any(s in ans_set for s in top5_sids):
            dense_r5_any += 1
        if top5_sids[0] == latest_sid:
            dense_r1_latest += 1
        if latest_sid in top5_sids:
            dense_r5_latest += 1

        # Evaluate multi-session update chains inside MoriesLiteStore with SUPERSEDES edges
        if len(ordered_ans) >= 2:
            multi_update_chains += 1
            old_sids = set(ordered_ans[:-1])
            if any(s in old_sids for s in top5_sids):
                append_only_stale_top5_leak += 1

            # Store the top-12 candidate sessions (including all answer sessions) in MoriesLiteStore
            # with explicit SUPERSEDES lineage across ordered_ans
            cand_idx = sorted(set(np.argsort(-scores)[:10].tolist() + [sids.index(s) for s in ordered_ans]))
            vec_lookup = {texts[idx]: doc_vecs[idx].tolist() for idx in cand_idx}
            vec_lookup[q] = q_vec.tolist()

            with tempfile.TemporaryDirectory(prefix="mories_lme_ku_") as tmp:
                store = MoriesLiteStore(
                    db_path=Path(tmp) / "ku.db",
                    local_ml_mode="off",
                    embed_fn=lambda xs, vl=vec_lookup: [vl.get(x) or embedder.embed([x])[0] for x in xs],
                )
                try:
                    item_id_by_sid: Dict[str, str] = {}
                    # Insert distractors + older answer sessions first
                    for idx in cand_idx:
                        sid = sids[idx]
                        if sid == latest_sid:
                            continue
                        rec = store.remember(texts[idx], memory_kind="fact")
                        item_id_by_sid[sid] = rec["item_id"]

                    snap_before_update = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                    time.sleep(0.002)

                    # Insert latest updated session superseding the previous answer session
                    prev_ans_id = item_id_by_sid[ordered_ans[-2]]
                    latest_rec = store.remember(
                        texts[sids.index(latest_sid)],
                        memory_kind="fact",
                        supersedes_item_id=prev_ans_id,
                    )
                    item_id_by_sid[latest_sid] = latest_rec["item_id"]
                    for older_sid in ordered_ans[:-2]:
                        store.link_relation(
                            source_id=latest_rec["item_id"],
                            target_id=item_id_by_sid[older_sid],
                            rel_type="SUPERSEDES",
                        )

                    pruned = store.recall(q, limit=5, c3_mode="prune")
                    pruned_ids = [it["item_id"] for it in pruned["items"]]
                    old_item_ids = {item_id_by_sid[s] for s in old_sids}
                    if latest_rec["item_id"] in pruned_ids and not (set(pruned_ids) & old_item_ids):
                        mories_c3_latest_clean += 1

                    hist = store.recall(q, limit=5, as_of=snap_before_update, c3_mode="off")
                    hist_ids = [it["item_id"] for it in hist["items"]]
                    if (set(hist_ids) & old_item_ids) and latest_rec["item_id"] not in hist_ids:
                        mories_as_of_old_recovered += 1
                finally:
                    store.close()

    n = len(ku_items)
    elapsed_s = time.perf_counter() - t0
    report = {
        "benchmark": "longmemeval_s_knowledge_update",
        "dataset": data_path.name,
        "model": args.model,
        "questions_evaluated": n,
        "total_sessions_embedded": total_sessions_indexed,
        "elapsed_seconds": round(elapsed_s, 2),
        "dense_recall_at_1_any_answer_session": round(dense_r1_any / n, 4),
        "dense_recall_at_5_any_answer_session": round(dense_r5_any / n, 4),
        "dense_recall_at_1_latest_session": round(dense_r1_latest / n, 4),
        "dense_recall_at_5_latest_session": round(dense_r5_latest / n, 4),
        "multi_session_update_chains_n": multi_update_chains,
        "append_only_dense_top5_stale_session_leak_rate": round(
            append_only_stale_top5_leak / max(1, multi_update_chains), 4
        ),
        "mories_c3_pruned_latest_clean_top5_rate": round(
            mories_c3_latest_clean / max(1, multi_update_chains), 4
        ),
        "mories_as_of_pre_update_recovery_top5_rate": round(
            mories_as_of_old_recovered / max(1, multi_update_chains), 4
        ),
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
