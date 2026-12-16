#!/usr/bin/env python3
"""Mories Lite 7-Tool Stdio MCP Server (Zero-Docker SQLite WAL)."""
from __future__ import annotations

import asyncio
from collections import OrderedDict
from contextlib import contextmanager
import os
from pathlib import Path
import threading
from typing import Any, Dict, Iterator, List, Optional, Tuple
import urllib.parse

from fastmcp import FastMCP
from . import projects as _PROJ_MOD
from . import store as _LITE_MOD

__version__ = "0.9.3"
LITE_MCP_TOOL_NAMES: frozenset[str] = frozenset({
    "mories_lite_status",
    "mories_lite_index",
    "mories_lite_remember",
    "mories_lite_search",
    "mories_lite_certify",
    "mories_lite_item",
    "mories_lite_export",
})

MAX_OPEN_ENGINES = 4
_ENGINE_POOL: "OrderedDict[str, Any]" = OrderedDict()
_ENGINE_META: Dict[str, Dict[str, str]] = {}
_ENGINE_REFS: Dict[str, int] = {}
_ENGINE_LOCK = threading.Lock()


def _default_db_path(project: Optional[str] = None) -> Path:
    path, _, _ = _PROJ_MOD.resolve_db_path(project=project)
    return path


def _default_agent_id() -> str:
    return os.environ.get("MORIES_LITE_AGENT_ID", "default").strip() or "default"


def _resolve_mcp_agent(requested: Optional[str], *, field_name: str) -> str:
    """Enforce server-pinned MORIES_LITE_AGENT_ID when configured; reject cross-agent spoofing."""
    pinned = os.environ.get("MORIES_LITE_AGENT_ID", "").strip()
    if pinned:
        if requested is not None and str(requested).strip() and str(requested).strip() != pinned:
            raise _LITE_MOD.PersonalLiteValidationError(
                f"{field_name} cannot override server-pinned MORIES_LITE_AGENT_ID"
            )
        return pinned
    if requested is not None and str(requested).strip():
        return str(requested).strip()
    return "default"


def _mcp_allow_plaintext_export() -> bool:
    return os.environ.get("MORIES_LITE_MCP_ALLOW_PLAINTEXT_EXPORT", "0").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def _resolve_mcp_wiki_export_dir(raw_out_dir: str) -> Path:
    """Scope MCP wiki_export strictly under MORIES_LITE_WIKI_EXPORT_ROOT (default <lite_home>/wiki_exports)."""
    clean = str(raw_out_dir or "").strip()
    if not clean or any(ord(c) < 32 or ord(c) == 127 for c in clean):
        raise _LITE_MOD.PersonalLiteValidationError("Invalid out_dir for action='wiki_export'")
    env_root = os.environ.get("MORIES_LITE_WIKI_EXPORT_ROOT", "").strip()
    base_root = Path(env_root).expanduser() if env_root else (_PROJ_MOD.resolve_lite_home() / "wiki_exports")
    _PROJ_MOD._reject_symlinks_in_path(base_root, label="wiki_export_root")
    base_root.mkdir(parents=True, exist_ok=True)
    root_resolved = base_root.resolve()

    cand = Path(clean).expanduser()
    if ".." in cand.parts:
        raise _LITE_MOD.PersonalLiteValidationError("Path traversal '..' is forbidden in MCP wiki_export out_dir")
    target = cand if cand.is_absolute() else (root_resolved / cand)
    _PROJ_MOD._reject_symlinks_in_path(target, label="out_dir")
    target_resolved = target.resolve()
    try:
        target_resolved.relative_to(root_resolved)
    except ValueError:
        raise _LITE_MOD.PersonalLiteValidationError(
            f"MCP wiki_export out_dir must stay inside {root_resolved} "
            "(set MORIES_LITE_WIKI_EXPORT_ROOT or use CLI `mories-lite wiki-export` for arbitrary paths)"
        ) from None
    return target_resolved


def _detect_existing_crypto(db_path: Path) -> bool:
    if not db_path.is_file():
        return False
    import sqlite3

    try:
        quoted = urllib.parse.quote(str(db_path.resolve()), safe="/:")
        conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=1.0)
        try:
            row = conn.execute(
                "SELECT v FROM lite_meta WHERE k = 'crypto_enabled'"
            ).fetchone()
            return row is not None and str(row[0]).strip().lower() in ("1", "true", "yes")
        finally:
            conn.close()
    except sqlite3.Error:
        return False


def _acquire_engine_locked(project: Optional[str] = None) -> Tuple[str, Any, Dict[str, str]]:
    target_path, proj_label, source = _PROJ_MOD.resolve_db_path(project=project)
    if project is not None and str(project).strip():
        clean_proj = _PROJ_MOD.validate_project_slug(project, allow_personal=True)
        if clean_proj != "personal" and not target_path.exists():
            raise _LITE_MOD.PersonalLiteValidationError(
                f"Project {clean_proj!r} is not initialized; run `mories-lite project init {clean_proj}` first"
            )
    key = str(target_path)
    cached = _ENGINE_POOL.get(key)
    if cached is not None:
        _ENGINE_POOL.move_to_end(key)
        return key, cached, dict(_ENGINE_META.get(key) or {})
    env_crypto = os.environ.get("MORIES_LITE_CRYPTO", "0").strip().lower() in ("1", "true", "yes")
    crypto = env_crypto or _detect_existing_crypto(target_path)
    emb_url = os.environ.get("MORIES_LITE_EMBEDDING_URL", "").strip() or None
    emb_model = os.environ.get("MORIES_LITE_EMBEDDING_MODEL", "BAAI/bge-m3").strip() or "BAAI/bge-m3"
    emb_key = os.environ.get("MORIES_LITE_EMBEDDING_API_KEY", "").strip() or None
    conf_url = os.environ.get("MORIES_LITE_CONFORMAL_URL", "").strip() or None
    conf_model = os.environ.get("MORIES_LITE_CONFORMAL_MODEL", "").strip() or None
    cal_file = os.environ.get("MORIES_LITE_CALIBRATION_FILE", "").strip() or None
    local_ml = os.environ.get("MORIES_LITE_LOCAL_ML", "off").strip().lower() or "off"
    onnx_dir = os.environ.get("MORIES_LITE_ONNX_EMBED_DIR", "").strip() or None
    eng = _LITE_MOD.MoriesPersonalLiteEngine(
        db_path=target_path,
        crypto_enabled=crypto,
        embedding_base_url=emb_url,
        embedding_model=emb_model,
        embedding_api_key=emb_key,
        conformal_sidecar_url=conf_url,
        conformal_model=conf_model,
        conformal_calibration_path=cal_file,
        local_ml_mode=local_ml,
        onnx_embed_dir=onnx_dir,
    )
    meta = {"project": proj_label, "resolution_source": source}
    _ENGINE_POOL[key] = eng
    _ENGINE_META[key] = meta
    _ENGINE_POOL.move_to_end(key)
    _evict_idle_engines_locked(exclude_key=key)
    return key, eng, dict(meta)


def _evict_idle_engines_locked(*, exclude_key: Optional[str] = None) -> None:
    """Evict LRU engines strictly when refcount == 0 and != exclude_key (prevents self-eviction & use-after-close)."""
    if len(_ENGINE_POOL) <= MAX_OPEN_ENGINES:
        return
    to_close: List[Any] = []
    for k in list(_ENGINE_POOL.keys()):
        if len(_ENGINE_POOL) <= MAX_OPEN_ENGINES:
            break
        if k == exclude_key or _ENGINE_REFS.get(k, 0) > 0:
            continue
        old_eng = _ENGINE_POOL.pop(k, None)
        _ENGINE_META.pop(k, None)
        _ENGINE_REFS.pop(k, None)
        if old_eng is not None:
            to_close.append(old_eng)
    for old_eng in to_close:
        try:
            with old_eng._lock:
                old_eng.close()
        except Exception:
            pass


@contextmanager
def _borrow_engine(project: Optional[str] = None) -> Iterator[Tuple[Any, Dict[str, str]]]:
    """Thread-safe refcounted engine lease preventing LRU close while an operation is active."""
    with _ENGINE_LOCK:
        key, eng, meta = _acquire_engine_locked(project=project)
        _ENGINE_REFS[key] = _ENGINE_REFS.get(key, 0) + 1
    try:
        yield eng, meta
    finally:
        with _ENGINE_LOCK:
            rem = max(0, _ENGINE_REFS.get(key, 1) - 1)
            if rem == 0:
                _ENGINE_REFS.pop(key, None)
            else:
                _ENGINE_REFS[key] = rem
            _evict_idle_engines_locked()


def get_engine(project: Optional[str] = None):
    """Resolve and return a cached engine (LRU <= MAX_OPEN_ENGINES).

    Security invariant: MCP never auto-creates arbitrary new project DB files on demand;
    explicit non-'personal' projects must be initialized via `mories-lite project init <slug>`.
    """
    with _ENGINE_LOCK:
        _, eng, _ = _acquire_engine_locked(project=project)
        return eng


def reset_engine_for_tests() -> None:
    with _ENGINE_LOCK:
        while _ENGINE_POOL:
            _, eng = _ENGINE_POOL.popitem(last=False)
            try:
                eng.close()
            except Exception:
                pass
        _ENGINE_META.clear()
        _ENGINE_REFS.clear()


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
        "Scope memories cleanly per repository via optional `project` (isolated ~/.mories/lite/projects/<slug>.db "
        "alongside global personal.db; initialize new projects via `mories-lite project init <slug> --bind-cwd`). "
        "Manage Turn-0 pointers, working_state, sessions, handoffs, 0-LLM audit, and Obsidian wiki export via "
        "mories_lite_index (index|reflect|upsert_synthesis|project_state_dag|sessions|upsert_session|close_session|"
        "post_handoff|poll_handoffs|audit|wiki_export). "
        "Write memories in 1 step via mories_lite_remember (inspect possible_supersedes_candidates hints to link "
        "SUPERSEDES or CONTRADICTS; keep working_state out-of-band). "
        "Recall via mories_lite_search with positive-intent queries, optional doc_type/tag filters, expand_hops=1..2 "
        "(to include RELATED_TO papers/patents/reports in related_items), and c3_mode='prune'|'prune_and_hydrate'. "
        "PROVENANCE RULE: When answering with numbers, tables, LaTeX formulas, or figures from recalled memories, "
        "always cite source provenance from metadata (source_file, line_start-line_end, heading, page if present, "
        "identifiers such as DOI/patent ID, and item_id); if metadata.figures is present, surface figure caption and path. "
        "Promote reusable project decisions to global personal.db via mories_lite_item(action='promote_to_personal'). "
        "Use `mories-lite prime` (SessionStart) and `mories-lite pre-compact` (PreCompact) hooks for automatic 0-LLM priming."
    ),
)


@mcp.tool()
async def mories_lite_status(project: Optional[str] = None) -> Dict[str, Any]:
    """Return Personal Lite runtime status, project binding, DB size, active agents/sessions, unread handoffs, and RSS."""
    try:
        def _run() -> Dict[str, Any]:
            with _borrow_engine(project=project) as (eng, meta):
                st = eng.status()
                if meta:
                    st["project"] = meta.get("project", "personal")
                    st["resolution_source"] = meta.get("resolution_source", "")
                return st

        return await asyncio.to_thread(_run)
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_index(
    action: str = "index",
    namespace: str = "default",
    project: Optional[str] = None,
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
    act_low = str(action or "index").strip().lower()
    try:
        eff_viewer = _resolve_mcp_agent(viewer_agent_id, field_name="viewer_agent_id")
        if act_low == "audit":
            from .dream_audit import audit_store_conflicts

            def _do_audit() -> Dict[str, Any]:
                with _borrow_engine(project=project) as (eng, _):
                    return audit_store_conflicts(
                        eng,
                        namespace=namespace,
                        viewer_agent_id=eff_viewer,
                        auto_link_contradicts=bool(auto_link),
                    )

            return await asyncio.to_thread(_do_audit)
        if act_low == "wiki_export":
            if not out_dir:
                return {"ok": False, "error": "validation_error", "detail": "out_dir is required for action='wiki_export'"}
            safe_out_dir = _resolve_mcp_wiki_export_dir(out_dir)
            from .wiki_export import export_markdown_wiki

            # Never honor caller-supplied allow_plaintext_export=True without explicit server-side env opt-in
            eff_allow_plain = bool(allow_plaintext_export) and _mcp_allow_plaintext_export()

            def _do_wiki() -> Dict[str, Any]:
                with _borrow_engine(project=project) as (eng, _):
                    return export_markdown_wiki(
                        eng,
                        safe_out_dir,
                        namespace=namespace,
                        viewer_agent_id=eff_viewer,
                        allow_plaintext_export=eff_allow_plain,
                    )

            return await asyncio.to_thread(_do_wiki)
        eff_agent = agent_id
        eff_from = from_agent
        eff_to = to_agent
        if os.environ.get("MORIES_LITE_AGENT_ID", "").strip():
            if act_low in ("upsert_session", "close_session"):
                eff_agent = _resolve_mcp_agent(agent_id, field_name="agent_id")
            elif act_low == "post_handoff":
                eff_from = _resolve_mcp_agent(from_agent, field_name="from_agent")
            elif act_low == "poll_handoffs":
                eff_to = _resolve_mcp_agent(to_agent, field_name="to_agent")

        def _do_index() -> Dict[str, Any]:
            with _borrow_engine(project=project) as (eng, _):
                return eng.memory_index(
                    action=action,
                    namespace=namespace,
                    prefix=prefix,
                    topic=topic,
                    summary_markdown=summary_markdown,
                    working_state=working_state,
                    evidence_ids=evidence_ids,
                    memory_kind=memory_kind,
                    agent_id=eff_agent,
                    session_id=session_id,
                    conversation_id=conversation_id,
                    viewer_agent_id=eff_viewer,
                    from_agent=eff_from,
                    to_agent=eff_to,
                    title=title,
                    status=status,
                    after_seq=after_seq,
                    ack_up_to_seq=ack_up_to_seq,
                    max_lines=max_lines,
                    as_of=as_of,
                    seed_item_ids=seed_item_ids,
                    max_hops=max_hops,
                )

        return await asyncio.to_thread(_do_index)
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_remember(
    content: str,
    namespace: str = "default",
    project: Optional[str] = None,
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
    try:
        eff_agent = _resolve_mcp_agent(agent_id, field_name="agent_id")
        def _do_remember() -> Dict[str, Any]:
            with _borrow_engine(project=project) as (eng, _):
                return eng.remember(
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

        return await asyncio.to_thread(_do_remember)
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_search(
    query: str,
    limit: int = 8,
    namespace: str = "default",
    project: Optional[str] = None,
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
    tag: Optional[str] = None,
    doc_type: Optional[str] = None,
) -> Dict[str, Any]:
    """Recall memories (retrieval_lane='memory'|'corpus'|'auto') with bi-temporal C3 pruning, hybrid dense/BM25 scoring, optional tag/doc_type filters, RELATED_TO graph expansion (expand_hops=1..2), and visibility isolation."""
    try:
        eff_viewer = _resolve_mcp_agent(viewer_agent_id, field_name="viewer_agent_id")
        def _do_search() -> Dict[str, Any]:
            with _borrow_engine(project=project) as (eng, _):
                return eng.recall(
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
                    tag=tag,
                    doc_type=doc_type,
                )

        return await asyncio.to_thread(_do_search)
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_certify(
    question: str,
    claims: List[Dict[str, Any]],
    namespace: str = "default",
    project: Optional[str] = None,
    viewer_agent_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
    as_of: Optional[str] = None,
    alpha: float = 0.01,
) -> Dict[str, Any]:
    """Verify claims against visible active evidence via Split-Conformal NLI verifier (fails closed honestly if unconfigured or uncalibrated)."""
    try:
        eff_viewer = _resolve_mcp_agent(viewer_agent_id, field_name="viewer_agent_id")
        def _do_certify() -> Dict[str, Any]:
            with _borrow_engine(project=project) as (eng, _):
                return eng.certify(
                    question=question,
                    claims=claims,
                    namespace=namespace,
                    viewer_agent_id=eff_viewer,
                    conversation_id=conversation_id,
                    as_of=as_of,
                    alpha=alpha,
                )

        return await asyncio.to_thread(_do_certify)
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_item(
    action: str,
    item_id: Optional[str] = None,
    namespace: str = "default",
    project: Optional[str] = None,
    target_id: Optional[str] = None,
    rel_type: Optional[str] = None,
    subject_id: Optional[str] = None,
    viewer_agent_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
    reason: Optional[str] = None,
    confirmed: bool = False,
) -> Dict[str, Any]:
    """Manage a memory item: 'detail', 'revoke', 'link_relation', 'unlink_relation', 'shred', 'forget_subject', or 'promote_to_personal'."""
    act = str(action or "").strip().lower()
    try:
        eff_viewer = _resolve_mcp_agent(viewer_agent_id, field_name="viewer_agent_id")
        if act == "detail":
            def _do_detail() -> Dict[str, Any]:
                with _borrow_engine(project=project) as (eng, _):
                    return eng.get_item(
                        item_id or "",
                        namespace=namespace,
                        viewer_agent_id=eff_viewer,
                        conversation_id=conversation_id,
                    )

            return await asyncio.to_thread(_do_detail)
        if act == "revoke":
            def _do_revoke() -> Dict[str, Any]:
                with _borrow_engine(project=project) as (eng, _):
                    return eng.revoke_item(
                        item_id or "",
                        namespace=namespace,
                        viewer_agent_id=eff_viewer,
                        conversation_id=conversation_id,
                        reason=reason,
                    )

            return await asyncio.to_thread(_do_revoke)
        if act == "link_relation":
            def _do_link() -> Dict[str, Any]:
                with _borrow_engine(project=project) as (eng, _):
                    return eng.link_relation(
                        source_id=item_id or "",
                        target_id=target_id or "",
                        rel_type=rel_type or "",
                        namespace=namespace,
                        viewer_agent_id=eff_viewer,
                        conversation_id=conversation_id,
                        reason=reason,
                    )

            return await asyncio.to_thread(_do_link)
        if act == "unlink_relation":
            def _do_unlink() -> Dict[str, Any]:
                with _borrow_engine(project=project) as (eng, _):
                    return eng.unlink_relation(
                        source_id=item_id or "",
                        target_id=target_id or "",
                        rel_type=rel_type or "",
                        namespace=namespace,
                        viewer_agent_id=eff_viewer,
                        conversation_id=conversation_id,
                    )

            return await asyncio.to_thread(_do_unlink)
        if act == "shred":
            def _do_shred() -> Dict[str, Any]:
                with _borrow_engine(project=project) as (eng, _):
                    return eng.shred_item(
                        item_id or "",
                        namespace=namespace,
                        viewer_agent_id=eff_viewer,
                        conversation_id=conversation_id,
                        confirmed=confirmed,
                    )

            return await asyncio.to_thread(_do_shred)
        if act == "forget_subject":
            def _do_forget() -> Dict[str, Any]:
                with _borrow_engine(project=project) as (eng, _):
                    return eng.forget_subject(
                        subject_id or "",
                        namespace=namespace,
                        viewer_agent_id=eff_viewer,
                        conversation_id=conversation_id,
                        confirmed=confirmed,
                    )

            return await asyncio.to_thread(_do_forget)
        if act == "promote_to_personal":
            def _promote() -> Dict[str, Any]:
                with _borrow_engine(project=project) as (src_eng, meta):
                    src_proj = str(project or meta.get("project") or "").strip()
                    if not src_proj or src_proj in ("personal", "custom"):
                        raise _LITE_MOD.PersonalLiteValidationError(
                            "promote_to_personal requires a named project store (not 'personal' or 'custom')"
                        )
                    with _borrow_engine(project="personal") as (pers_eng, _):
                        return _PROJ_MOD.promote_item_to_personal(
                            src_eng,
                            pers_eng,
                            item_id=item_id or "",
                            from_project=src_proj,
                            namespace=namespace,
                            viewer_agent_id=eff_viewer,
                        )

            return await asyncio.to_thread(_promote)
        return {
            "ok": False,
            "error": "validation_error",
            "detail": (
                f"Unsupported action {action!r}; expected "
                "detail|revoke|link_relation|unlink_relation|shred|forget_subject|promote_to_personal"
            ),
        }
    except Exception as exc:
        return _safe_error(exc)


@mcp.tool()
async def mories_lite_export(
    namespace: str = "default",
    project: Optional[str] = None,
    include_revoked: bool = False,
    agent_id: Optional[str] = None,
    session_id: Optional[str] = None,
    conversation_id: Optional[str] = None,
    viewer_agent_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Export visible memories, relations, and working_state with SHA-256 integrity for backup or Enterprise promotion."""
    try:
        eff_viewer = _resolve_mcp_agent(viewer_agent_id, field_name="viewer_agent_id")

        def _export() -> Dict[str, Any]:
            with _borrow_engine(project=project) as (eng, _):
                if eng.crypto_enabled and not _mcp_allow_plaintext_export():
                    raise _LITE_MOD.PersonalLiteValidationError(
                        "Refusing plaintext MCP export from crypto_enabled=True DB "
                        "(use CLI `mories-lite export --allow-plaintext-export` or set MORIES_LITE_MCP_ALLOW_PLAINTEXT_EXPORT=1)"
                    )
                return eng.export_bundle(
                    namespace=namespace,
                    include_revoked=include_revoked,
                    agent_id=agent_id,
                    session_id=session_id,
                    conversation_id=conversation_id,
                    viewer_agent_id=eff_viewer,
                )

        return await asyncio.to_thread(_export)
    except Exception as exc:
        return _safe_error(exc)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
