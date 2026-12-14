#!/usr/bin/env python3
"""Mories Lite 7-Tool Stdio MCP Server (Zero-Docker SQLite WAL)."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import threading
from typing import Any, Dict, List, Optional

from fastmcp import FastMCP
from . import store as _LITE_MOD

__version__ = "0.5.1"
LITE_MCP_TOOL_NAMES: frozenset[str] = frozenset({
    "mories_lite_status",
    "mories_lite_index",
    "mories_lite_remember",
    "mories_lite_search",
    "mories_lite_certify",
    "mories_lite_item",
    "mories_lite_export",
})

_ENGINE_SINGLETON: Optional[Any] = None
_ENGINE_LOCK = threading.Lock()


def _default_db_path() -> Path:
    raw = os.environ.get("MORIES_LITE_DB_PATH", "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".mories" / "lite" / "mories_lite.db"


def _default_agent_id() -> str:
    return os.environ.get("MORIES_LITE_AGENT_ID", "default").strip() or "default"


def get_engine():
    global _ENGINE_SINGLETON
    if _ENGINE_SINGLETON is not None:
        return _ENGINE_SINGLETON
    with _ENGINE_LOCK:
        if _ENGINE_SINGLETON is None:
            crypto = os.environ.get("MORIES_LITE_CRYPTO", "0").strip().lower() in ("1", "true", "yes")
            emb_url = os.environ.get("MORIES_LITE_EMBEDDING_URL", "").strip() or None
            emb_model = os.environ.get("MORIES_LITE_EMBEDDING_MODEL", "BAAI/bge-m3").strip() or "BAAI/bge-m3"
            emb_key = os.environ.get("MORIES_LITE_EMBEDDING_API_KEY", "").strip() or None
            conf_url = os.environ.get("MORIES_LITE_CONFORMAL_URL", "").strip() or None
            local_ml = os.environ.get("MORIES_LITE_LOCAL_ML", "off").strip().lower() or "off"
            onnx_dir = os.environ.get("MORIES_LITE_ONNX_EMBED_DIR", "").strip() or None
            _ENGINE_SINGLETON = _LITE_MOD.MoriesPersonalLiteEngine(
                db_path=_default_db_path(),
                crypto_enabled=crypto,
                embedding_base_url=emb_url,
                embedding_model=emb_model,
                embedding_api_key=emb_key,
                conformal_sidecar_url=conf_url,
                local_ml_mode=local_ml,
                onnx_embed_dir=onnx_dir,
            )
        return _ENGINE_SINGLETON


def reset_engine_for_tests() -> None:
    global _ENGINE_SINGLETON
    with _ENGINE_LOCK:
        if _ENGINE_SINGLETON is not None:
            _ENGINE_SINGLETON.close()
            _ENGINE_SINGLETON = None


def _safe_error(exc: Exception) -> Dict[str, Any]:
    if isinstance(exc, _LITE_MOD.PersonalLiteValidationError):
        return {"ok": False, "error": "validation_error", "detail": str(exc)}
    if isinstance(exc, _LITE_MOD.PersonalLiteKeyDestroyedError):
        return {"ok": False, "error": "key_destroyed", "detail": str(exc)}
    if isinstance(exc, _LITE_MOD.PersonalLiteError):
        return {"ok": False, "error": "personal_lite_error", "detail": str(exc)}
    return {"ok": False, "error": type(exc).__name__, "detail": "internal_error"}


mcp = FastMCP(
    "Mories Personal Lite",
    version=__version__,
    instructions=(
        "Zero-Docker local multi-agent Mories Personal Lite (7 tools). "
        "Manage sessions/conversations/handoffs via mories_lite_index "
        "(index|reflect|upsert_synthesis|project_state_dag|sessions|upsert_session|close_session|post_handoff|poll_handoffs). "
        "Write memories in 1 step via mories_lite_remember (with agent_id/session_id/conversation_id/visibility; "
        "inspect possible_supersedes_candidates hints to link SUPERSEDES or CONTRADICTS). "
        "Recall via mories_lite_search with positive-intent queries and optional c3_mode='prune'|'prune_and_hydrate'."
    ),
)


@mcp.tool()
async def mories_lite_status() -> Dict[str, Any]:
    """Return Personal Lite runtime status, DB size, active agents/sessions, unread handoffs, and RSS."""
    try:
        return await asyncio.to_thread(lambda: get_engine().status())
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_index(
    action: str = "index",
    namespace: str = "default",
    prefix: str = "",
    topic: str = "",
    summary_markdown: Optional[str] = None,
    working_state: Optional[Dict[str, Any]] = None,
    evidence_ids: Optional[List[str]] = None,
    memory_kind: Optional[str] = None,
    agent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
    viewer_agent_id: Optional[str] = None,
    from_agent: Optional[str] = None,
    to_agent: Optional[str] = None,
    title: str = "",
    status: Optional[str] = None,
    after_seq: int = 0,
    ack_up_to_seq: Optional[int] = None,
    max_lines: int = 120,
    as_of: Optional[str] = None,
    seed_item_ids: Optional[List[str]] = None,
    max_hops: int = 2,
    auto_link: bool = False,
    out_dir: Optional[str] = None,
    allow_plaintext_export: bool = False,
) -> Dict[str, Any]:
    """Pointer catalog, working_state reflection, DAG projection, sessions, handoff inbox, 0-LLM audit, and wiki export."""
    eff_viewer = viewer_agent_id if viewer_agent_id is not None else _default_agent_id()
    act_low = str(action or "index").strip().lower()
    try:
        if act_low == "audit":
            from .dream_audit import audit_store_conflicts

            return await asyncio.to_thread(
                lambda: audit_store_conflicts(
                    get_engine(),
                    namespace=namespace,
                    viewer_agent_id=eff_viewer,
                    auto_link_contradicts=bool(auto_link),
                )
            )
        if act_low == "wiki_export":
            if not out_dir:
                return {"ok": False, "error": "validation_error", "detail": "out_dir is required for action='wiki_export'"}
            from .wiki_export import export_markdown_wiki

            return await asyncio.to_thread(
                lambda: export_markdown_wiki(
                    get_engine(),
                    out_dir,
                    namespace=namespace,
                    viewer_agent_id=eff_viewer,
                    allow_plaintext_export=bool(allow_plaintext_export),
                )
            )
        return await asyncio.to_thread(
            lambda: get_engine().memory_index(
                action=action,
                namespace=namespace,
                prefix=prefix,
                topic=topic,
                summary_markdown=summary_markdown,
                working_state=working_state,
                evidence_ids=evidence_ids,
                memory_kind=memory_kind,
                agent_id=agent_id,
                session_id=session_id,
                conversation_id=conversation_id,
                viewer_agent_id=eff_viewer,
                from_agent=from_agent,
                to_agent=to_agent,
                title=title,
                status=status,
                after_seq=after_seq,
                ack_up_to_seq=ack_up_to_seq,
                max_lines=max_lines,
                as_of=as_of,
                seed_item_ids=seed_item_ids,
                max_hops=max_hops,
            )
        )
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_remember(
    content: str,
    namespace: str = "default",
    memory_kind: str = "fact",
    valid_time: Optional[str] = None,
    subject_id: Optional[str] = None,
    agent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
    visibility: str = "shared_local",
    supersedes_item_id: Optional[str] = None,
    contradicts_item_id: Optional[str] = None,
    request_id: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Store an active memory with agent/session/conversation scoping and advisory possible_supersedes_candidates hints."""
    eff_agent = agent_id if agent_id is not None else _default_agent_id()
    try:
        return await asyncio.to_thread(
            lambda: get_engine().remember(
                content=content,
                namespace=namespace,
                memory_kind=memory_kind,
                valid_time=valid_time,
                subject_id=subject_id,
                agent_id=eff_agent,
                session_id=session_id,
                conversation_id=conversation_id,
                visibility=visibility,
                supersedes_item_id=supersedes_item_id,
                contradicts_item_id=contradicts_item_id,
                request_id=request_id,
                metadata=metadata,
            )
        )
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_search(
    query: str,
    limit: int = 8,
    namespace: str = "default",
    memory_kind: Optional[str] = None,
    agent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
    viewer_agent_id: Optional[str] = None,
    as_of: Optional[str] = None,
    query_timestamp: Optional[str] = None,
    mode: str = "standard",
    c3_mode: str = "off",
    epistemic_phase: str = "exhale_verify",
    retrieval_lane: str = "memory",
    rerank: str = "none",
    rerank_top_n: int = 12,
    ood_logit_floor: Optional[float] = None,
    expand_hops: int = 0,
) -> Dict[str, Any]:
    """Recall memories (retrieval_lane='memory'|'corpus'|'auto') with bi-temporal C3 pruning, hybrid dense/lexical or BM25+RRF scoring, optional Cross-Encoder rerank, and visibility isolation."""
    eff_viewer = viewer_agent_id if viewer_agent_id is not None else _default_agent_id()
    try:
        return await asyncio.to_thread(
            lambda: get_engine().recall(
                query=query,
                limit=limit,
                namespace=namespace,
                memory_kind=memory_kind,
                agent_id=agent_id,
                session_id=session_id,
                conversation_id=conversation_id,
                viewer_agent_id=eff_viewer,
                as_of=as_of,
                query_timestamp=query_timestamp,
                mode=mode,
                c3_mode=c3_mode,
                epistemic_phase=epistemic_phase,
                retrieval_lane=retrieval_lane,
                rerank=rerank,
                rerank_top_n=rerank_top_n,
                ood_logit_floor=ood_logit_floor,
                expand_hops=expand_hops,
            )
        )
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_certify(
    question: str,
    claims: List[Dict[str, Any]],
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
    as_of: Optional[str] = None,
    alpha: float = 0.01,
) -> Dict[str, Any]:
    """Verify claims against visible active evidence via Split-Conformal NLI verifier (fails closed honestly if unconfigured or uncalibrated)."""
    eff_viewer = viewer_agent_id if viewer_agent_id is not None else _default_agent_id()
    try:
        return await asyncio.to_thread(
            lambda: get_engine().certify(
                question=question,
                claims=claims,
                namespace=namespace,
                viewer_agent_id=eff_viewer,
                conversation_id=conversation_id,
                as_of=as_of,
                alpha=alpha,
            )
        )
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_item(
    action: str,
    item_id: Optional[str] = None,
    namespace: str = "default",
    target_id: Optional[str] = None,
    rel_type: Optional[str] = None,
    subject_id: Optional[str] = None,
    viewer_agent_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
    reason: Optional[str] = None,
    confirmed: bool = False,
) -> Dict[str, Any]:
    """Manage a memory item: 'detail', 'revoke', 'link_relation', 'unlink_relation', 'shred', or 'forget_subject'."""
    act = str(action or "").strip().lower()
    eff_viewer = viewer_agent_id if viewer_agent_id is not None else _default_agent_id()
    try:
        if act == "detail":
            return await asyncio.to_thread(
                lambda: get_engine().get_item(
                    item_id or "",
                    namespace=namespace,
                    viewer_agent_id=eff_viewer,
                    conversation_id=conversation_id,
                )
            )
        if act == "revoke":
            return await asyncio.to_thread(
                lambda: get_engine().revoke_item(
                    item_id or "",
                    namespace=namespace,
                    viewer_agent_id=eff_viewer,
                    conversation_id=conversation_id,
                    reason=reason,
                )
            )
        if act == "link_relation":
            return await asyncio.to_thread(
                lambda: get_engine().link_relation(
                    source_id=item_id or "",
                    target_id=target_id or "",
                    rel_type=rel_type or "",
                    namespace=namespace,
                    viewer_agent_id=eff_viewer,
                    conversation_id=conversation_id,
                    reason=reason,
                )
            )
        if act == "unlink_relation":
            return await asyncio.to_thread(
                lambda: get_engine().unlink_relation(
                    source_id=item_id or "",
                    target_id=target_id or "",
                    rel_type=rel_type or "",
                    namespace=namespace,
                    viewer_agent_id=eff_viewer,
                    conversation_id=conversation_id,
                )
            )
        if act == "shred":
            return await asyncio.to_thread(
                lambda: get_engine().shred_item(
                    item_id or "",
                    namespace=namespace,
                    viewer_agent_id=eff_viewer,
                    conversation_id=conversation_id,
                    confirmed=confirmed,
                )
            )
        if act == "forget_subject":
            return await asyncio.to_thread(
                lambda: get_engine().forget_subject(
                    subject_id or "",
                    namespace=namespace,
                    viewer_agent_id=eff_viewer,
                    conversation_id=conversation_id,
                    confirmed=confirmed,
                )
            )
        return {
            "ok": False,
            "error": "validation_error",
            "detail": (
                f"Unsupported action {action!r}; expected "
                "detail|revoke|link_relation|unlink_relation|shred|forget_subject"
            ),
        }
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_export(
    namespace: str = "default",
    include_revoked: bool = False,
    agent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
    viewer_agent_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Export visible memories, relations, and working_state with SHA-256 integrity for backup or Enterprise promotion."""
    eff_viewer = viewer_agent_id if viewer_agent_id is not None else _default_agent_id()
    try:
        return await asyncio.to_thread(
            lambda: get_engine().export_bundle(
                namespace=namespace,
                include_revoked=include_revoked,
                agent_id=agent_id,
                session_id=session_id,
                conversation_id=conversation_id,
                viewer_agent_id=eff_viewer,
            )
        )
    except Exception as exc:
        return _safe_error(exc)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
