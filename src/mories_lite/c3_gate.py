"""Pure-stdlib Anti-Pink-Elephant Positive-Intent Guard & C3 Active-Edge Gate.

Provides zero-dependency belief-revision pruning and positive-intent enforcement:
  1. `enforce_positive_intent_query`: rejects negative/exclusion clauses ("avoid",
     "exclude", "do not", "제외", "피해", "말고", etc.) that cause dense/lexical
     retrievers to retrieve the very blocked/superseded items the caller tried to avoid.
  2. `apply_c3_search_gate`: prunes `superseded_by_edge` items from active recall,
     surfaces `CONFLICT_HOLD` warnings on contradicted records, and optionally hydrates
     active replacement peers from the sealed state-DAG projection (`prune_and_hydrate`).
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Sequence

_NEGATIVE_QUERY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("en_avoid", re.compile(r"\b(?:avoid|exclude|excluding|without|except|ignore|skip)\b", re.IGNORECASE)),
    ("en_negation", re.compile(r"\b(?:do\s+not|don't|never\s+use|not\s+using|no\s+longer)\b", re.IGNORECASE)),
    ("en_blocked_paths", re.compile(r"\bblocked_paths?\b", re.IGNORECASE)),
    ("ko_exclude", re.compile(r"(?:제외(?:하고|해|된)?|피해(?:서|라)?|말고|쓰지\s*마|사용\s*금지|사용하지\s*않)")),
)


def enforce_positive_intent_query(query: str) -> Dict[str, Any]:
    """Verify a retrieval query expresses positive intent only (Anti-Pink-Elephant guard)."""
    q = str(query or "").strip()
    if not q:
        return {"ok": False, "reason": "Empty query", "matched_rules": []}
    matched: List[str] = []
    for name, pat in _NEGATIVE_QUERY_PATTERNS:
        if pat.search(q):
            matched.append(name)
    if matched:
        return {
            "ok": False,
            "reason": (
                "Negative/exclusion clause detected in retrieval query "
                f"(rules={matched}). Keep blocked paths out-of-band in working_state "
                "and formulate retrieval queries with positive intent only."
            ),
            "matched_rules": matched,
        }
    return {"ok": True, "reason": "positive_intent_verified", "matched_rules": []}


def apply_c3_search_gate(
    *,
    query: str,
    raw_items: Sequence[Mapping[str, Any]],
    limit: int = 8,
    c3_mode: str = "prune",
    recall_mode: str = "standard",
    epistemic_phase: str = "exhale_verify",
    expected_exp_namespace: Optional[str] = None,
    dag_payload: Optional[Mapping[str, Any]] = None,
    peer_item_store: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Prune superseded items and optionally hydrate active replacements from state DAG."""
    pos = enforce_positive_intent_query(query)
    if not pos.get("ok", False):
        return {
            "ok": False,
            "error": "positive_intent_guard_rejected",
            "reason": pos.get("reason"),
            "epistemic_status": "GATE_REJECTED",
            "items": [],
        }

    kept: List[Dict[str, Any]] = []
    pruned_ids: List[str] = []
    contradicted_ids: List[str] = []
    seen_ids: set[str] = set()

    for item in raw_items:
        rec = dict(item)
        iid = str(rec.get("item_id") or "")
        if rec.get("superseded_by_edge"):
            if iid:
                pruned_ids.append(iid)
            continue
        if rec.get("has_active_contradiction") and iid:
            contradicted_ids.append(iid)
        kept.append(rec)
        if iid:
            seen_ids.add(iid)

    hydrated_ids: List[str] = []
    if c3_mode == "prune_and_hydrate" and pruned_ids and isinstance(dag_payload, Mapping) and peer_item_store:
        pruned_set = set(pruned_ids)
        replacement_ids: List[str] = []
        for edge in dag_payload.get("edges") or ():
            if not isinstance(edge, Mapping):
                continue
            rel = str(
                edge.get("relation") or edge.get("relation_type") or edge.get("polarity") or ""
            ).strip().upper()
            src = str(edge.get("source") or edge.get("source_item_id") or edge.get("src") or "")
            dst = str(edge.get("target") or edge.get("target_item_id") or edge.get("dst") or "")
            if rel == "SUPERSEDES" and dst in pruned_set and src and src not in seen_ids:
                replacement_ids.append(src)
        for rid in replacement_ids:
            peer = peer_item_store.get(rid)
            if peer and not peer.get("superseded_by_edge"):
                rec = dict(peer)
                rec["hydrated_replacement"] = True
                kept.insert(0, rec)
                seen_ids.add(rid)
                hydrated_ids.append(rid)

    final_items = kept[: max(1, int(limit))]
    status = "CONFLICT_HOLD" if contradicted_ids else ("PRUNED_AND_HYDRATED" if hydrated_ids else "CERTIFIED_ACTIVE")
    return {
        "ok": True,
        "items": final_items,
        "track3_c3": {
            "engine": "mories_lite_stdlib_c3",
            "mode": c3_mode,
            "recall_mode": recall_mode,
            "epistemic_phase": epistemic_phase,
            "epistemic_status": status,
            "pruned_superseded_count": len(pruned_ids),
            "pruned_item_ids": pruned_ids,
            "hydrated_replacement_ids": hydrated_ids,
            "active_contradiction_ids": contradicted_ids,
            "projection_sha256": (dag_payload or {}).get("projection_sha256") if isinstance(dag_payload, Mapping) else None,
        },
    }


__all__ = [
    "apply_c3_search_gate",
    "enforce_positive_intent_query",
]
