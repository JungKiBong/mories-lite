"""Pure-Stdlib Local Read-Only Memory Dashboard & Search UI (`mories-lite ui`).

Security invariants:
  - Strictly loopback-only bind (`127.0.0.1` / `localhost` / `::1`, IPv4 + IPv6); non-loopback hosts fail closed.
  - Strictly read-only (`GET` / `HEAD` only; ALL other verbs return JSON `405 Method Not Allowed` with security headers).
  - DNS-rebinding defense: requires exactly one HTTP `Host` header strictly matching loopback host + valid port (`403` otherwise).
  - Zero external CDN assets; strict CSP (`default-src 'none'; script-src 'self'; form-action 'none'`); all memory text rendered via `textContent`.
  - Fail-closed on `crypto_enabled=True` / `lite_deks` / `ENC_V1:` / corrupt DBs unless explicitly opted in (`allow_plaintext_ui=True`).
  - Only serves allowlisted existing projects from `mories_home` (or symlink-validated `--db-path`); never exposes filesystem `db_path` over HTTP.
"""
from __future__ import annotations

from collections import Counter
import hmac
import html
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .dream_audit import audit_store_conflicts
from .projects import list_projects, resolve_db_path, resolve_lite_home, validate_project_slug
from .store import (
    ALLOWED_DOC_TYPES,
    ALLOWED_MEMORY_KINDS,
    MoriesPersonalLiteEngine,
    PersonalLiteKeyDestroyedError,
    PersonalLiteValidationError,
    _ENC_PREFIX,
    _is_item_visible_to_viewer,
    _validate_db_path,
    _validate_namespace,
)

ALLOWED_UI_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_LOOPBACK_HOST_RE = re.compile(r"\A(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?\Z")
_CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "img-src 'none'; "
    "form-action 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)
_STATIC_VIEW_CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'none'; "
    "form-action 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)
_OFFLINE_META_CSP_HEADER = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'none'; "
    "form-action 'none'; "
    "base-uri 'none'"
)
_LOOPBACK_BASE_URL_RE = re.compile(r"\Ahttp://(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?\Z")
_ITEM_ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,128}\Z")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_OVERVIEW_SYNC_AUDIT_ITEMS = 1_000
MAX_AUDIT_RESPONSE_CONFLICTS = 100
MAX_SOURCE_VIEW_CHUNKS = 500
MAX_MD_TABLE_COLS = 64
MAX_MD_TABLE_ROWS = 500
MAX_MD_TABLE_CELLS = 10_000


def _detect_db_crypto_fail_closed(db_path: Path) -> bool:
    """Validate path safety (no symlinks/traversal) and detect encrypted DB fail-closed."""
    validated = _validate_db_path(db_path)
    if not validated.is_file():
        raise PersonalLiteValidationError(f"Mories Lite DB does not exist: {validated.name}")
    uri = f"file:{urllib.parse.quote(validated.as_posix(), safe='/:')}?mode=ro"
    try:
        con = sqlite3.connect(uri, uri=True, timeout=2.0)
    except sqlite3.Error as exc:
        raise PersonalLiteValidationError(f"Unable to open SQLite DB fail-closed: {exc}") from exc
    try:
        con.execute("PRAGMA query_only = ON")
        con.execute("PRAGMA trusted_schema = OFF")
        tables = {
            str(r[0])
            for r in con.execute("SELECT name, sql FROM sqlite_master WHERE type = 'table'").fetchall()
            if str(r[1] or "").lstrip().upper().startswith("CREATE TABLE")
        }
        if "lite_meta" not in tables or "lite_items" not in tables:
            raise PersonalLiteValidationError("Target file is not a valid Mories Lite database")
        row = con.execute("SELECT v FROM lite_meta WHERE k = 'crypto_enabled'").fetchone()
        if row is not None and str(row[0]).strip().lower() in ("1", "true", "yes"):
            return True
        if "lite_deks" in tables and con.execute("SELECT 1 FROM lite_deks LIMIT 1").fetchone() is not None:
            return True
        enc_row = con.execute(
            "SELECT 1 FROM lite_items WHERE content LIKE ? OR metadata_json LIKE ? LIMIT 1",
            (f"{_ENC_PREFIX}%", f"{_ENC_PREFIX}%"),
        ).fetchone()
        return enc_row is not None
    except sqlite3.Error as exc:
        raise PersonalLiteValidationError(f"SQLite metadata inspection failed (fail-closed): {exc}") from exc
    finally:
        con.close()


def _is_loopback_host_headers(host_headers: Optional[Sequence[str]]) -> bool:
    """Strictly require exactly one Host header matching loopback host + optional valid TCP port."""
    if not host_headers or len(host_headers) != 1:
        return False
    raw = str(host_headers[0] or "").strip().lower()
    m = _LOOPBACK_HOST_RE.match(raw)
    if not m:
        return False
    port_str = m.group(1)
    if port_str is not None:
        try:
            pnum = int(port_str)
        except ValueError:
            return False
        if pnum < 1 or pnum > 65535:
            return False
    return True


def _short_graph_label(item: Mapping[str, Any]) -> str:
    txt = re.sub(r"\s+", " ", str(item.get("content") or item.get("preview") or "")).strip()
    txt = re.sub(r"^#+\s*", "", txt)
    if len(txt) > 36:
        txt = txt[:35] + "…"
    return txt or str(item.get("item_id") or "")[:12]


def _build_graph_payload(
    *,
    hit_items: Sequence[Mapping[str, Any]],
    neighbor_items: Sequence[Mapping[str, Any]],
    rels: Sequence[Mapping[str, Any]],
    sup_targets: set[str],
    conflict_ids: set[str],
    max_nodes: int = 32,
) -> Dict[str, Any]:
    """Build a bounded, visibility-safe node/edge payload for the pure-SVG dashboard graph."""
    nodes_by_id: Dict[str, Dict[str, Any]] = {}
    for role, seq in (("hit", hit_items), ("neighbor", neighbor_items)):
        for it in seq:
            iid = str(it.get("item_id") or "")
            if not iid or iid in nodes_by_id:
                continue
            meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
            nodes_by_id[iid] = {
                "id": iid,
                "label": _short_graph_label(it),
                "kind": str(it.get("memory_kind") or "fact"),
                "doc_type": str(meta.get("doc_type") or it.get("doc_type") or "knowledge"),
                "role": role,
                "superseded": bool(it.get("superseded_by_edge")) or (iid in sup_targets),
                "contradicted": bool(it.get("has_active_contradiction")) or (iid in conflict_ids),
            }
            if len(nodes_by_id) >= max_nodes:
                break
        if len(nodes_by_id) >= max_nodes:
            break

    edges: List[Dict[str, Any]] = []
    seen_edges: set[Tuple[str, str, str]] = set()
    for r in rels:
        s = str(r.get("source_id") or "")
        t = str(r.get("target_id") or "")
        rt = str(r.get("rel_type") or "RELATED_TO")
        if s not in nodes_by_id or t not in nodes_by_id or s == t:
            continue
        key = (s, t, rt)
        if key in seen_edges:
            continue
        seen_edges.add(key)
        edges.append(
            {
                "source": s,
                "target": t,
                "rel_type": rt,
                "reason": str(r.get("reason") or "")[:120],
            }
        )
        if len(edges) >= 80:
            break
    return {
        "node_count": len(nodes_by_id),
        "edge_count": len(edges),
        "nodes": list(nodes_by_id.values()),
        "edges": edges,
    }


def _build_search_graph(
    store: MoriesPersonalLiteEngine,
    *,
    items: Sequence[Mapping[str, Any]],
    related_items: Sequence[Mapping[str, Any]],
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Query active visible edges connecting search hits AND 1-2 hop neighbors (including hit-to-hit edges)."""
    ns = _validate_namespace(namespace)
    all_ids: List[str] = []
    seen: set[str] = set()
    for seq in (items, related_items):
        for it in seq:
            iid = str(it.get("item_id") or "")
            if iid and iid not in seen:
                seen.add(iid)
                all_ids.append(iid)
            if len(all_ids) >= 32:
                break
        if len(all_ids) >= 32:
            break
    if not all_ids:
        return {"node_count": 0, "edge_count": 0, "nodes": [], "edges": []}

    conn = store._require_conn()
    with store._lock:
        ph = ",".join("?" for _ in all_ids)
        rel_rows = conn.execute(
            f"SELECT rel_type, source_id, target_id, reason FROM lite_relations "
            f"WHERE namespace = ? AND state = 'active' "
            f"AND source_id IN ({ph}) AND target_id IN ({ph}) "
            f"ORDER BY created_at ASC, rel_id ASC LIMIT 80",
            (ns, *all_ids, *all_ids),
        ).fetchall()
    rels = [dict(r) for r in rel_rows]
    sup_targets = {str(r["target_id"]) for r in rels if str(r["rel_type"]) == "SUPERSEDES"}
    conflict_ids: set[str] = set()
    for r in rels:
        if str(r["rel_type"]) == "CONTRADICTS":
            conflict_ids.add(str(r["source_id"]))
            conflict_ids.add(str(r["target_id"]))
    return _build_graph_payload(
        hit_items=items,
        neighbor_items=related_items,
        rels=rels,
        sup_targets=sup_targets,
        conflict_ids=conflict_ids,
    )


def _overview_payload(
    store: MoriesPersonalLiteEngine,
    *,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    projects: Sequence[Mapping[str, Any]] = (),
    active_project: str = "personal",
    mcp_active_project: Optional[str] = None,
    home: Optional[Path] = None,
) -> Dict[str, Any]:
    ns = _validate_namespace(namespace)
    conn = store._require_conn()
    with store._lock:
        visible = store._fetch_visible_items_locked(
            conn, ns, viewer_agent_id=viewer_agent_id, include_all_visibilities=False
        )
        raw_rels = store._active_relations_snapshot(conn, ns)
        ws_rows = conn.execute(
            "SELECT topic_key, topic, summary_markdown, working_state_json, updated_at FROM lite_working_state "
            "WHERE namespace = ? ORDER BY updated_at DESC LIMIT 32",
            (ns,),
        ).fetchall()
        topics: List[Dict[str, Any]] = []
        for r in ws_rows:
            try:
                dec_topic = store._decrypt_working_state_topic_locked(conn, ns, r)
                summary_txt, ws_obj = store._decrypt_working_state_row_locked(conn, ns, r)
            except PersonalLiteKeyDestroyedError:
                continue
            topics.append(
                {
                    "topic": str(dec_topic),
                    "summary_markdown": str(summary_txt or "")[:300],
                    "working_state": ws_obj if isinstance(ws_obj, Mapping) else None,
                    "updated_at": str(r["updated_at"] or ""),
                }
            )
        ep = store._get_namespace_epoch_locked(conn, ns)

    vis_ids = {str(it["item_id"]) for it in visible}
    rels = [
        r
        for r in raw_rels
        if str(r["source_id"]) in vis_ids and str(r["target_id"]) in vis_ids
    ]
    sup_targets = {str(r["target_id"]) for r in rels if str(r["rel_type"]) == "SUPERSEDES"}

    by_kind: Counter[str] = Counter()
    by_doc_type: Counter[str] = Counter()
    by_tag: Counter[str] = Counter()
    by_pack: Counter[str] = Counter()
    by_rel: Counter[str] = Counter(str(r["rel_type"]) for r in rels)

    recent_items: List[Dict[str, Any]] = []
    for it in visible:
        iid = str(it["item_id"])
        is_sup = iid in sup_targets
        by_kind[str(it.get("memory_kind") or "fact")] += 1
        meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
        dt = str(meta.get("doc_type") or "knowledge").strip().lower()
        by_doc_type[dt] += 1
        sp = str(meta.get("source_pack") or "").strip()
        if sp:
            by_pack[sp] += 1
        raw_tags = meta.get("tags")
        if isinstance(raw_tags, list):
            for t in raw_tags[:20]:
                ts = str(t or "").strip().lstrip("#")
                if ts:
                    by_tag[ts] += 1
        if len(recent_items) < 12 and not is_sup:
            recent_items.append(
                {
                    "item_id": iid,
                    "memory_kind": it.get("memory_kind"),
                    "doc_type": dt,
                    "valid_time": it.get("valid_time"),
                    "preview": str(it.get("content") or "")[:200],
                    "source_file": meta.get("source_file"),
                    "line_start": meta.get("line_start"),
                    "line_end": meta.get("line_end"),
                    "page": meta.get("page"),
                    "source_pack": sp or None,
                    "tags": list(raw_tags[:8]) if isinstance(raw_tags, list) else [],
                }
            )

    audit_deferred = len(visible) > MAX_OVERVIEW_SYNC_AUDIT_ITEMS
    if audit_deferred:
        conflicts_found = 0
        conflicts_list: List[Dict[str, Any]] = []
    else:
        bundle_snap = {"items": visible, "relations": rels}
        audit = audit_store_conflicts(
            store,
            namespace=ns,
            viewer_agent_id=viewer_agent_id,
            auto_link_contradicts=False,
            bundle=bundle_snap,
        )
        conflicts_found = int(audit.get("conflicts_found") or 0)
        conflicts_list = list(audit.get("conflicts") or [])[:12]

    # Strip filesystem db_path before returning project catalog over HTTP
    public_projects = [
        {
            "slug": str(p.get("slug") or ""),
            "is_default": bool(p.get("is_default")),
            "is_mcp_active": bool(mcp_active_project and str(p.get("slug") or "") == mcp_active_project),
            "read_only": bool(p.get("read_only")),
        }
        for p in projects
        if p.get("slug")
    ]
    # Build overview graph prioritizing connected items so the graph view is populated immediately
    conflict_ids: set[str] = set()
    connected_ids: set[str] = set()
    for r in rels:
        s_id, t_id = str(r["source_id"]), str(r["target_id"])
        connected_ids.add(s_id)
        connected_ids.add(t_id)
        if str(r["rel_type"]) == "CONTRADICTS":
            conflict_ids.add(s_id)
            conflict_ids.add(t_id)
    connected_items = [it for it in visible if str(it["item_id"]) in connected_ids][:24]
    overview_hits = connected_items if connected_items else visible[:12]
    overview_graph = _build_graph_payload(
        hit_items=overview_hits,
        neighbor_items=(),
        rels=rels,
        sup_targets=sup_targets,
        conflict_ids=conflict_ids,
        max_nodes=24,
    )
    synced_sources_out: List[Dict[str, Any]] = []
    watch_status_out: Dict[str, Any] = {"running": False, "last_delta_at": ""}
    try:
        from .sources import load_sources as _load_sources, sanitize_source_for_ui as _sanitize_source
        from .sync import get_watch_status as _get_watch_status

        ws_info = _get_watch_status(home=home, clean_stale=False)
        watch_status_out = {
            "running": bool(ws_info.get("running")),
            "last_delta_at": str(ws_info.get("last_delta_at") or ""),
        }
        reg = _load_sources(home=home)
        for sid, cfg in sorted(reg.items()):
            if str(cfg.get("project") or "personal") != str(active_project or "personal"):
                continue
            s_entry = _sanitize_source(cfg)
            meta_s = store.get_sync_source_meta(sid)
            s_entry["last_sync_at"] = str(meta_s.get("last_sync_at") or "")
            s_entry["last_status"] = str(meta_s.get("last_status") or "never")
            s_entry["files_tracked"] = int(meta_s.get("files_tracked") or 0)
            synced_sources_out.append(s_entry)
    except Exception:
        pass
    ephemeral_telemetry_out: Dict[str, Any] = {
        "bytes_offloaded": 0,
        "bytes_returned": 0,
        "estimated_tokens_saved": 0,
        "savings_pct": 0.0,
        "captures_count": 0,
        "active_captures": 0,
        "events_recorded": 0,
        "events_skipped": 0,
        "active_events": 0,
    }
    try:
        from .ephemeral import get_ephemeral_telemetry as _get_eph_tel

        ephemeral_telemetry_out = _get_eph_tel(
            project=str(active_project or "personal"),
            home=home,
            custom_db_path=(store.db_path if str(active_project or "") in ("pinned", "custom") else None),
        )
    except Exception:
        pass
    return {
        "ok": True,
        "active_project": active_project,
        "mcp_active_project": mcp_active_project,
        "read_only": bool(store.read_only),
        "namespace": ns,
        "epoch": ep.get("epoch", 0),
        "total_active": len(visible),
        "superseded_count": len(sup_targets),
        "current_active": max(0, len(visible) - len(sup_targets)),
        "by_memory_kind": dict(sorted(by_kind.items())),
        "by_doc_type": dict(sorted(by_doc_type.items())),
        "by_rel_type": dict(sorted(by_rel.items())),
        "top_tags": [{"tag": t, "count": c} for t, c in by_tag.most_common(24)],
        "source_packs": [{"pack": p, "count": c} for p, c in by_pack.most_common(24)],
        "audit_deferred": audit_deferred,
        "conflicts_found": conflicts_found,
        "conflicts": conflicts_list,
        "working_states": topics,
        "recent_items": recent_items,
        "graph": overview_graph,
        "projects": public_projects,
        "synced_sources": synced_sources_out,
        "watch_status": watch_status_out,
        "ephemeral_telemetry": ephemeral_telemetry_out,
    }


def _item_detail_with_links(
    store: MoriesPersonalLiteEngine,
    item_id: str,
    *,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Single-item O(deg) lookup with visibility-checked direct neighbors (never full-table scans)."""
    ns = _validate_namespace(namespace)
    conn = store._require_conn()
    with store._lock:
        trow = conn.execute(
            "SELECT * FROM lite_items WHERE namespace = ? AND state = 'active' AND item_id = ?",
            (ns, item_id),
        ).fetchone()
        if trow is None or not _is_item_visible_to_viewer(
            dict(trow), viewer_agent_id=viewer_agent_id, conversation_id=None
        ):
            return {"ok": False, "error": "not_found", "detail": f"Item not found: {item_id}"}
        try:
            target = store._row_to_item_dict(conn, trow, include_content=True)
        except PersonalLiteKeyDestroyedError:
            return {"ok": False, "error": "not_found", "detail": f"Item not found: {item_id}"}

        rel_rows = conn.execute(
            """
            SELECT r.rel_type, r.source_id, r.target_id, r.reason
            FROM lite_relations r
            WHERE r.namespace = ? AND r.state = 'active'
              AND (r.source_id = ? OR r.target_id = ?)
            ORDER BY r.created_at ASC, r.rel_id ASC
            LIMIT 64
            """,
            (ns, item_id, item_id),
        ).fetchall()
        peer_ids = sorted(
            {
                str(r["target_id"]) if str(r["source_id"]) == item_id else str(r["source_id"])
                for r in rel_rows
            }
        )[:32]
        peers_by_id: Dict[str, Dict[str, Any]] = {}
        if peer_ids:
            ph = ",".join("?" for _ in peer_ids)
            prows = conn.execute(
                f"SELECT * FROM lite_items WHERE namespace = ? AND state = 'active' AND item_id IN ({ph})",
                (ns, *peer_ids),
            ).fetchall()
            for pr in prows:
                if not _is_item_visible_to_viewer(
                    dict(pr), viewer_agent_id=viewer_agent_id, conversation_id=None
                ):
                    continue
                try:
                    pdict = store._row_to_item_dict(conn, pr, include_content=True)
                    peers_by_id[str(pdict["item_id"])] = pdict
                except PersonalLiteKeyDestroyedError:
                    continue

    links: List[Dict[str, Any]] = []
    for r in rel_rows:
        s, t = str(r["source_id"]), str(r["target_id"])
        if s == item_id and t in peers_by_id:
            peer = peers_by_id[t]
            links.append(
                {
                    "direction": "outbound",
                    "rel_type": str(r["rel_type"]),
                    "reason": r["reason"],
                    "peer_id": t,
                    "peer_kind": peer.get("memory_kind"),
                    "peer_preview": str(peer.get("content") or "")[:160],
                }
            )
        elif t == item_id and s in peers_by_id:
            peer = peers_by_id[s]
            links.append(
                {
                    "direction": "inbound",
                    "rel_type": str(r["rel_type"]),
                    "reason": r["reason"],
                    "peer_id": s,
                    "peer_kind": peer.get("memory_kind"),
                    "peer_preview": str(peer.get("content") or "")[:160],
                }
            )
        if len(links) >= 32:
            break
    return {"ok": True, "item": target, "links": links}


def _safe_int_meta(val: Any, default: int = 0) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _validate_item_id_param(item_id: str) -> str:
    iid = str(item_id or "").strip()
    if not _ITEM_ID_RE.match(iid) or ".." in iid:
        raise PersonalLiteValidationError("Invalid item_id")
    return iid


def _validate_source_file_param(source_file: str) -> str:
    sf = str(source_file or "").strip()
    if not sf or len(sf) > 512 or _CTRL_CHARS_RE.search(sf):
        raise PersonalLiteValidationError("Invalid source_file parameter")
    return sf


def _validate_dashboard_base(dashboard_base: str) -> str:
    """Allow relative root (`""` / `"/"`) or loopback HTTP origin only (fail-closed)."""
    raw = str(dashboard_base or "").strip().rstrip("/")
    if not raw:
        return ""
    m = _LOOPBACK_BASE_URL_RE.match(raw.lower())
    if not m:
        raise PersonalLiteValidationError("dashboard_base must be relative or a loopback http:// URL")
    if m.group(1) is not None:
        pnum = int(m.group(1))
        if pnum < 1 or pnum > 65535:
            raise PersonalLiteValidationError("Invalid port in dashboard_base")
    return raw


def _safe_anchor_id(item_id: str) -> str:
    return "chunk-" + re.sub(r"[^A-Za-z0-9_.:-]", "_", str(item_id or ""))


def _build_viewer_href(
    route: str,
    *,
    dashboard_base: str = "",
    project: Optional[str] = None,
    namespace: str = "default",
    extra: Optional[Mapping[str, str]] = None,
    fragment: str = "",
) -> str:
    base = _validate_dashboard_base(dashboard_base)
    params: List[Tuple[str, str]] = []
    if namespace:
        params.append(("namespace", str(namespace)))
    if project and project not in ("pinned", "custom"):
        params.append(("project", str(project)))
    if extra:
        for k, v in extra.items():
            if v is not None and str(v) != "":
                params.append((str(k), str(v)))
    qs = urllib.parse.urlencode(params)
    url = f"{base}{route}"
    if qs:
        url += f"?{qs}"
    if fragment:
        url += f"#{urllib.parse.quote(fragment, safe='_.:-')}"
    return url


def get_source_document_chunks(
    store: MoriesPersonalLiteEngine,
    source_file: str,
    *,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    max_chunks: int = MAX_SOURCE_VIEW_CHUNKS,
) -> Dict[str, Any]:
    """Reassemble all active visible chunks stored from a given `metadata.source_file`."""
    ns = _validate_namespace(namespace)
    sf = _validate_source_file_param(source_file)
    cap = max(1, min(MAX_SOURCE_VIEW_CHUNKS, int(max_chunks)))
    conn = store._require_conn()
    matched: List[Dict[str, Any]] = []
    sup_targets: set[str] = set()
    conflict_ids: set[str] = set()
    with store._lock:
        if not getattr(store, "crypto_enabled", False):
            try:
                rows = conn.execute(
                    "SELECT * FROM lite_items "
                    "WHERE namespace = ? AND state = 'active' "
                    "AND json_extract(metadata_json, '$.source_file') = ?",
                    (ns, sf),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = conn.execute(
                    "SELECT * FROM lite_items WHERE namespace = ? AND state = 'active'",
                    (ns,),
                ).fetchall()
            for r in rows:
                if not _is_item_visible_to_viewer(
                    dict(r), viewer_agent_id=viewer_agent_id, conversation_id=None
                ):
                    continue
                try:
                    it = store._row_to_item_dict(conn, r, include_content=True)
                except PersonalLiteKeyDestroyedError:
                    continue
                meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
                if str(meta.get("source_file") or "").strip() != sf:
                    continue
                matched.append(dict(it))
        else:
            visible = store._fetch_visible_items_locked(
                conn, ns, viewer_agent_id=viewer_agent_id, include_all_visibilities=False
            )
            for it in visible:
                meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
                if str(meta.get("source_file") or "").strip() != sf:
                    continue
                matched.append(dict(it))

    total = len(matched)
    if total == 0:
        return {
            "ok": False,
            "error": "not_found",
            "detail": f"No stored chunks found for source_file: {sf}",
            "source_file": sf,
            "namespace": ns,
            "total_chunks": 0,
            "chunks_truncated": False,
            "chunks": [],
        }

    matched.sort(
        key=lambda x: (
            _safe_int_meta((x.get("metadata") or {}).get("line_start"), 0),
            _safe_int_meta((x.get("metadata") or {}).get("chunk_index"), 0),
            str(x.get("item_id") or ""),
        )
    )
    selected = matched[:cap]
    with store._lock:
        selected_ids = [str(it["item_id"]) for it in selected]
        ph = ",".join("?" for _ in selected_ids)
        rel_rows = conn.execute(
            f"SELECT rel_type, source_id, target_id FROM lite_relations "
            f"WHERE namespace = ? AND state = 'active' "
            f"AND rel_type IN ('SUPERSEDES', 'CONTRADICTS') "
            f"AND (source_id IN ({ph}) OR target_id IN ({ph}))",
            (ns, *selected_ids, *selected_ids),
        ).fetchall()
        selected_id_set = set(selected_ids)
        peer_ids = sorted(
            {
                str(r["source_id"])
                for r in rel_rows
                if str(r["source_id"]) not in selected_id_set
            }
            | {
                str(r["target_id"])
                for r in rel_rows
                if str(r["target_id"]) not in selected_id_set
            }
        )
        visible_peer_ids = set(selected_ids)
        for off in range(0, len(peer_ids), 400):
            batch = peer_ids[off : off + 400]
            pph = ",".join("?" for _ in batch)
            prows = conn.execute(
                f"SELECT item_id, visibility, agent_id, conversation_id FROM lite_items "
                f"WHERE namespace = ? AND state = 'active' AND item_id IN ({pph})",
                (ns, *batch),
            ).fetchall()
            for pr in prows:
                if _is_item_visible_to_viewer(
                    dict(pr), viewer_agent_id=viewer_agent_id, conversation_id=None
                ):
                    visible_peer_ids.add(str(pr["item_id"]))
        for r in rel_rows:
            s_id, t_id, rtype = str(r["source_id"]), str(r["target_id"]), str(r["rel_type"])
            if s_id not in visible_peer_ids or t_id not in visible_peer_ids:
                continue
            if rtype == "SUPERSEDES":
                sup_targets.add(t_id)
            elif rtype == "CONTRADICTS":
                conflict_ids.add(s_id)
                conflict_ids.add(t_id)

    for entry in selected:
        iid = str(entry["item_id"])
        entry["superseded_by_edge"] = iid in sup_targets
        entry["has_active_contradiction"] = iid in conflict_ids

    return {
        "ok": True,
        "source_file": sf,
        "namespace": ns,
        "total_chunks": total,
        "chunks_truncated": total > cap,
        "chunks": selected,
    }


_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")
_INLINE_MATH_RE = re.compile(r"\$([^$\n]+?)\$")
_INLINE_BOLD_RE = re.compile(r"\*\*([^\n*]+?)\*\*")
_MD_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_MD_TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$")
_MD_UL_RE = re.compile(r"^\s*[-*+]\s+(.*)$")
_MD_OL_RE = re.compile(r"^\s*\d+\.\s+(.*)$")
_MD_HR_RE = re.compile(r"^\s*(?:-{3,}|\*{3,}|_{3,})\s*$")


_INLINE_CODE_PLACEHOLDER_RE = re.compile(r"\x00CODE(\d+)\x00")


def _render_inline_md(raw_text: str) -> str:
    """Strictly HTML-escape text first, then apply safe inline tags (single-pass restore, zero collision/expansion)."""
    escaped = html.escape(str(raw_text or "").replace("\x00", ""), quote=True)
    code_slots: List[str] = []

    def _stash_code(m: re.Match[str]) -> str:
        idx = len(code_slots)
        code_slots.append(f"<code>{m.group(1)}</code>")
        return f"\x00CODE{idx}\x00"

    s = _INLINE_CODE_RE.sub(_stash_code, escaped)
    s = _INLINE_MATH_RE.sub(r'<code class="math-inline">$\1$</code>', s)
    s = _INLINE_BOLD_RE.sub(r"<strong>\1</strong>", s)
    if code_slots:
        s = _INLINE_CODE_PLACEHOLDER_RE.sub(lambda m: code_slots[int(m.group(1))], s)
    return s


def _split_md_table_row(line: str) -> List[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [c.strip() for c in stripped.split("|")]


def _render_safe_markdown_html(text: str) -> str:
    """Pure-stdlib XSS-safe Markdown renderer for stored DB records (zero raw HTML passthrough)."""
    lines = str(text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: List[str] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("```") or stripped.startswith("~~~"):
            fence = stripped[:3]
            code_lines: List[str] = []
            i += 1
            while i < n and not lines[i].strip().startswith(fence):
                code_lines.append(lines[i])
                i += 1
            if i < n:
                i += 1
            out.append(f'<pre class="code-block"><code>{html.escape(chr(10).join(code_lines), quote=True)}</code></pre>')
            continue
        if stripped.startswith("$$"):
            if stripped.endswith("$$") and len(stripped) > 4:
                out.append(f'<pre class="math-block">{html.escape(stripped, quote=True)}</pre>')
                i += 1
                continue
            math_lines = [line]
            i += 1
            while i < n:
                math_lines.append(lines[i])
                if lines[i].strip().endswith("$$"):
                    i += 1
                    break
                i += 1
            out.append(f'<pre class="math-block">{html.escape(chr(10).join(math_lines), quote=True)}</pre>')
            continue
        hm = _MD_HEADING_RE.match(line)
        if hm:
            lvl = min(6, len(hm.group(1)) + 2)
            out.append(f"<h{lvl}>{_render_inline_md(hm.group(2))}</h{lvl}>")
            i += 1
            continue
        if _MD_HR_RE.match(line):
            out.append("<hr />")
            i += 1
            continue
        if "|" in line and i + 1 < n and _MD_TABLE_SEP_RE.match(lines[i + 1]):
            table_start = i
            headers = _split_md_table_row(line)
            i += 2
            body_rows: List[List[str]] = []
            while i < n and lines[i].strip() and "|" in lines[i]:
                body_rows.append(_split_md_table_row(lines[i]))
                i += 1
            col_count = len(headers)
            total_cells = col_count * (len(body_rows) + 1)
            if (
                col_count > MAX_MD_TABLE_COLS
                or len(body_rows) > MAX_MD_TABLE_ROWS
                or total_cells > MAX_MD_TABLE_CELLS
            ):
                raw_tbl = "\n".join(lines[table_start:i])
                out.append(f'<pre class="code-block"><code>{html.escape(raw_tbl, quote=True)}</code></pre>')
                continue
            thead = "".join(f"<th>{_render_inline_md(h)}</th>" for h in headers)
            tbody_parts: List[str] = []
            for row in body_rows:
                capped_row = row[:MAX_MD_TABLE_COLS]
                padded = capped_row + [""] * max(0, col_count - len(capped_row))
                cells = "".join(f"<td>{_render_inline_md(c)}</td>" for c in padded[: max(col_count, len(capped_row))])
                tbody_parts.append(f"<tr>{cells}</tr>")
            out.append(
                f'<div class="table-wrap"><table><thead><tr>{thead}</tr></thead>'
                f'<tbody>{"".join(tbody_parts)}</tbody></table></div>'
            )
            continue
        if stripped.startswith(">"):
            q_lines: List[str] = []
            while i < n and lines[i].strip().startswith(">"):
                q_lines.append(lines[i].strip().lstrip(">").lstrip())
                i += 1
            out.append("<blockquote>" + "<br />".join(_render_inline_md(ql) for ql in q_lines) + "</blockquote>")
            continue
        if _MD_UL_RE.match(line):
            items_html: List[str] = []
            while i < n:
                um = _MD_UL_RE.match(lines[i])
                if not um:
                    break
                items_html.append(f"<li>{_render_inline_md(um.group(1))}</li>")
                i += 1
            out.append(f"<ul>{''.join(items_html)}</ul>")
            continue
        if _MD_OL_RE.match(line):
            items_html = []
            while i < n:
                om = _MD_OL_RE.match(lines[i])
                if not om:
                    break
                items_html.append(f"<li>{_render_inline_md(om.group(1))}</li>")
                i += 1
            out.append(f"<ol>{''.join(items_html)}</ol>")
            continue
        para_lines: List[str] = []
        while i < n and lines[i].strip():
            nxt = lines[i]
            nxt_s = nxt.strip()
            if (
                nxt_s.startswith("```")
                or nxt_s.startswith("~~~")
                or nxt_s.startswith("$$")
                or _MD_HEADING_RE.match(nxt)
                or _MD_HR_RE.match(nxt)
                or _MD_UL_RE.match(nxt)
                or _MD_OL_RE.match(nxt)
                or nxt_s.startswith(">")
                or ("|" in nxt and i + 1 < n and _MD_TABLE_SEP_RE.match(lines[i + 1]))
            ):
                break
            para_lines.append(nxt)
            i += 1
        out.append("<p>" + "<br />".join(_render_inline_md(pl) for pl in para_lines) + "</p>")
    return "\n".join(out)


_STATIC_VIEW_CSS = """
  :root {
    --bg: #0f172a; --panel: #1e293b; --panel-2: #0b1220; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #34d399;
    --warn: #fbbf24; --danger: #f87171; --chip: #1e3a5f; --chip-text: #bae6fd;
    --chip-border: #0369a1; --notice-bg: #0c2340; --notice-text: #bae6fd;
    --code-bg: #09101d; --inline-code-bg: #0f172a; --math-text: #fde68a;
    --math-border: #78350f; --head-text: #f8fafc; --quote-text: #cbd5e1;
    --row-alt: rgba(15, 23, 42, 0.45); --pack-bg: #312e81; --pack-text: #c7d2fe; --pack-border: #4f46e5;
    --warn-bg: #451a03; --warn-border: #b45309; --danger-bg: #450a0a; --danger-border: #b91c1c;
  }
  :root[data-theme="light"] {
    --bg: #f8fafc; --panel: #ffffff; --panel-2: #f1f5f9; --border: #cbd5e1;
    --text: #0f172a; --muted: #475569; --accent: #0284c7; --ok: #059669;
    --warn: #b45309; --danger: #dc2626; --chip: #e0f2fe; --chip-text: #0369a1;
    --chip-border: #7dd3fc; --notice-bg: #e0f2fe; --notice-text: #0c4a6e;
    --code-bg: #f1f5f9; --inline-code-bg: #e2e8f0; --math-text: #92400e;
    --math-border: #f59e0b; --head-text: #0f172a; --quote-text: #334155;
    --row-alt: #f8fafc; --pack-bg: #eef2ff; --pack-text: #4338ca; --pack-border: #818cf8;
    --warn-bg: #fef3c7; --warn-border: #f59e0b; --danger-bg: #fee2e2; --danger-border: #f87171;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  header { padding: 14px 20px; border-bottom: 1px solid var(--border); background: var(--panel-2); display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; }
  header h1 { margin: 0; font-size: 17px; color: var(--head-text); }
  .sub { color: var(--muted); font-size: 12px; }
  main { max-width: 980px; margin: 0 auto; padding: 18px 20px 56px; }
  .notice { background: var(--notice-bg); border: 1px solid var(--chip-border); border-radius: 8px; padding: 10px 14px; font-size: 12.5px; color: var(--notice-text); margin-bottom: 16px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 16px; }
  .chunk-card { background: var(--panel-2); border: 1px solid var(--border); border-radius: 10px; padding: 15px; margin-bottom: 14px; }
  .chunk-card.cited { border: 2px solid var(--accent); box-shadow: 0 0 0 2px rgba(2, 132, 199, 0.25); }
  .chunk-card.superseded { opacity: 0.78; border-style: dashed; }
  .meta-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; font-size: 12px; color: var(--muted); }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; background: var(--chip); color: var(--chip-text); border: 1px solid var(--chip-border); }
  .badge.cited { background: #0284c7; color: #fff; border-color: #38bdf8; }
  .badge.warn { background: var(--warn-bg); color: var(--warn); border-color: var(--warn-border); }
  .badge.danger { background: var(--danger-bg); color: var(--danger); border-color: var(--danger-border); }
  .badge.pack { background: var(--pack-bg); color: var(--pack-text); border-color: var(--pack-border); }
  .md-body { font-size: 14.5px; word-break: break-word; }
  .md-body h3, .md-body h4, .md-body h5, .md-body h6 { margin: 14px 0 8px; color: var(--head-text); }
  .md-body p { margin: 8px 0; }
  .md-body ul, .md-body ol { margin: 8px 0; padding-left: 22px; }
  .md-body blockquote { margin: 10px 0; padding: 6px 12px; border-left: 3px solid var(--accent); background: var(--inline-code-bg); color: var(--quote-text); }
  .md-body code { background: var(--inline-code-bg); border: 1px solid var(--border); border-radius: 4px; padding: 1px 5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
  .md-body code.math-inline { color: var(--math-text); }
  .code-block, .math-block, .raw-pre { background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; white-space: pre-wrap; word-break: break-word; }
  .math-block { color: var(--math-text); border-color: var(--math-border); }
  .table-wrap { overflow-x: auto; margin: 10px 0; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; }
  th, td { border: 1px solid var(--border); padding: 7px 10px; text-align: left; }
  th { background: var(--panel-2); color: var(--head-text); }
  tr:nth-child(even) td { background: var(--row-alt); }
  .kv { display: grid; grid-template-columns: 160px 1fr; gap: 6px 12px; font-size: 13px; }
  .kv dt { color: var(--muted); }
  .kv dd { margin: 0; word-break: break-word; }
  .link-row { padding: 8px 10px; border: 1px solid var(--border); border-radius: 6px; background: var(--panel-2); margin-bottom: 8px; font-size: 13px; }
  details { margin-top: 12px; }
  summary { cursor: pointer; color: var(--muted); font-size: 12.5px; font-weight: 600; }
  .nav-links { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; font-size: 13px; }
  .btn-link { display: inline-block; background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 5px 10px; font-size: 12.5px; color: var(--text); }
  .btn-link.primary { background: #0284c7; border-color: #0284c7; color: #fff; font-weight: 600; }
"""


def _norm_lang(lang: str) -> str:
    return "ko" if str(lang or "").strip().lower().startswith("ko") else "en"


def _norm_theme(theme: str) -> str:
    return "light" if str(theme or "").strip().lower() == "light" else "dark"


_VIEW_LABELS: Dict[str, Dict[str, str]] = {
    "en": {
        "dashboard": "Dashboard",
        "jump_source": "Jump to Reassembled Source",
        "view_source": "View Full Source Document",
        "rec_heading": "Mories Lite — Stored DB Record",
        "rec_notice_strong": "Stored SQLite Record (Read-Only):",
        "rec_notice_body": "Rendered directly from the Mories Lite database, independent of whether the original file still exists on disk.",
        "verbatim_raw": "Verbatim Raw Stored Content",
        "provenance": "Provenance & Extracted Metadata",
        "relations": "Graph Relations",
        "reassembled_title": "Reassembled Source Document from SQLite DB",
        "src_heading": "Mories Lite — Stored Source Document",
        "src_notice_strong": "Reassembled from SQLite DB (Read-Only):",
        "src_notice_body": "Every chunk below is loaded directly from Mories Lite storage in line/chunk order — original disk path is never read.",
        "verbatim_chunk": "Verbatim Chunk Text",
        "cited_chunk": "CITED CHUNK",
        "superseded": "SUPERSEDED",
        "contradicts": "CONTRADICTS",
        "active_contradiction": "ACTIVE CONTRADICTION",
        "toggle_lang": "한국어",
        "toggle_theme_light": "Light",
        "toggle_theme_dark": "Dark",
    },
    "ko": {
        "dashboard": "대시보드",
        "jump_source": "재조립 원문으로 이동",
        "view_source": "원본 문서 전체 보기 (DB)",
        "rec_heading": "Mories Lite — DB 저장 원문 레코드",
        "rec_notice_strong": "SQLite DB 저장 레코드 (읽기 전용):",
        "rec_notice_body": "원본 파일의 디스크 존재 여부와 무관하게 Mories Lite DB에 저장된 실제 내용을 직접 렌더링합니다.",
        "verbatim_raw": "저장된 원문 텍스트 전체 보기",
        "provenance": "출처(Provenance) 및 추출 메타데이터",
        "relations": "지식 그래프 관계",
        "reassembled_title": "SQLite DB 재조립 원본 문서",
        "src_heading": "Mories Lite — DB 저장 원본 문서",
        "src_notice_strong": "SQLite DB 재조립 문서 (읽기 전용):",
        "src_notice_body": "아래 모든 청크는 과거 디스크 경로를 읽지 않고 Mories Lite DB에서 줄·청크 순으로 직접 복원했습니다.",
        "verbatim_chunk": "청크 원문 텍스트 보기",
        "cited_chunk": "인용 청크",
        "superseded": "대체됨(구버전)",
        "contradicts": "모순 충돌",
        "active_contradiction": "활성 모순 충돌",
        "toggle_lang": "EN",
        "toggle_theme_light": "라이트",
        "toggle_theme_dark": "다크",
    },
}


def _render_provenance_kv_html(
    item: Mapping[str, Any],
    *,
    project: str,
    namespace: str,
    dashboard_base: str,
    embedded_source_anchor: bool = False,
    lang: str = "en",
    theme: str = "dark",
) -> str:
    meta = item.get("metadata") if isinstance(item.get("metadata"), Mapping) else {}
    lg = _norm_lang(lang)
    th = _norm_theme(theme)
    rows: List[Tuple[str, str]] = [
        ("Item ID", f"<code>{html.escape(str(item.get('item_id') or ''), quote=True)}</code>"),
        ("Memory Kind", html.escape(str(item.get("memory_kind") or "fact"), quote=True)),
        ("Doc Type", html.escape(str(meta.get("doc_type") or "knowledge"), quote=True)),
        ("Valid Time", html.escape(str(item.get("valid_time") or ""), quote=True)),
        ("Namespace / Project", f"{html.escape(namespace, quote=True)} / {html.escape(project, quote=True)}"),
    ]
    sf = str(meta.get("source_file") or "").strip()
    if sf:
        loc = sf
        ls = meta.get("line_start")
        le = meta.get("line_end") or ls
        if ls:
            loc += f":{ls}-{le}"
        if meta.get("page"):
            loc += f" (p.{meta.get('page')})"
        if embedded_source_anchor:
            src_href = "#full-source-doc"
        else:
            src_href = _build_viewer_href(
                "/source",
                dashboard_base=dashboard_base,
                project=project,
                namespace=namespace,
                extra={"file": sf, "highlight": str(item.get("item_id") or ""), "lang": lg, "theme": th},
                fragment=_safe_anchor_id(str(item.get("item_id") or "")),
            )
        rows.append(
            (
                "Stored Source Doc",
                f'<a href="{html.escape(src_href, quote=True)}">{html.escape(loc, quote=True)}</a>',
            )
        )
    if meta.get("source_pack"):
        rows.append(("Knowledge Pack", f'<span class="badge pack">pack:{html.escape(str(meta.get("source_pack")), quote=True)}</span>'))
    if meta.get("source_id"):
        rows.append(("Sync Source", f'<span class="badge pack">source:{html.escape(str(meta.get("source_id")), quote=True)}</span>'))
    if meta.get("source_uri"):
        rows.append(("Source URI", f'<code>{html.escape(str(meta.get("source_uri")), quote=True)}</code>'))
    if isinstance(meta.get("identifiers"), list) and meta["identifiers"]:
        rows.append(("Identifiers", html.escape(", ".join(str(x) for x in meta["identifiers"][:16]), quote=True)))
    if isinstance(meta.get("tags"), list) and meta["tags"]:
        tags_html = " ".join(
            f'<span class="badge">#{html.escape(str(t).lstrip("#"), quote=True)}</span>'
            for t in meta["tags"][:20]
            if str(t).strip()
        )
        if tags_html:
            rows.append(("Tags", tags_html))
    if isinstance(meta.get("measurements"), list) and meta["measurements"]:
        rows.append(("Measurements", html.escape(", ".join(str(x) for x in meta["measurements"][:20]), quote=True)))
    if isinstance(meta.get("formulas"), list) and meta["formulas"]:
        rows.append(("Formulas", f"<code>{html.escape(' ; '.join(str(x) for x in meta['formulas'][:12]), quote=True)}</code>"))
    if isinstance(meta.get("figures"), list) and meta["figures"]:
        fig_parts: List[str] = []
        for f in meta["figures"][:12]:
            if isinstance(f, Mapping):
                cap = f.get("caption")
                path_val = f.get("path")
                prefix = f"{str(cap)} -> " if cap not in (None, "") else ""
                fig_parts.append(f"{prefix}{str(path_val or '')}")
            else:
                fig_parts.append(str(f))
        rows.append(("Figures (metadata)", html.escape(" | ".join(fig_parts), quote=True)))
    return "<dl class=\"kv\">" + "".join(f"<dt>{html.escape(k, quote=True)}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


def render_item_html(
    detail: Mapping[str, Any],
    *,
    project: str = "personal",
    namespace: str = "default",
    source_chunks: Optional[Mapping[str, Any]] = None,
    dashboard_base: str = "",
    offline_csp_meta: bool = False,
    lang: str = "en",
    theme: str = "dark",
) -> str:
    """Render a standalone, zero-JS, XSS-safe HTML page showing a stored SQLite item."""
    base = _validate_dashboard_base(dashboard_base)
    lg = _norm_lang(lang)
    th = _norm_theme(theme)
    lbl = _VIEW_LABELS[lg]
    item = detail.get("item") if isinstance(detail.get("item"), Mapping) else {}
    links = detail.get("links") if isinstance(detail.get("links"), list) else []
    iid = str(item.get("item_id") or "")
    meta = item.get("metadata") if isinstance(item.get("metadata"), Mapping) else {}
    sf = str(meta.get("source_file") or "").strip()
    content = str(item.get("content") or "")

    ui_extra = {"lang": lg, "theme": th}
    dash_href = _build_viewer_href("/", dashboard_base=base, project=project, namespace=namespace, extra=ui_extra)
    nav_parts = [f'<a class="btn-link" href="{html.escape(dash_href, quote=True)}">{html.escape(lbl["dashboard"], quote=True)}</a>']
    if not offline_csp_meta:
        alt_lang = "en" if lg == "ko" else "ko"
        alt_theme = "dark" if th == "light" else "light"
        lang_href = _build_viewer_href(
            f"/item/{urllib.parse.quote(iid, safe='')}",
            dashboard_base=base,
            project=project,
            namespace=namespace,
            extra={"lang": alt_lang, "theme": th},
        )
        theme_href = _build_viewer_href(
            f"/item/{urllib.parse.quote(iid, safe='')}",
            dashboard_base=base,
            project=project,
            namespace=namespace,
            extra={"lang": lg, "theme": alt_theme},
        )
        nav_parts.append(f'<a class="btn-link" href="{html.escape(lang_href, quote=True)}">{html.escape(lbl["toggle_lang"], quote=True)}</a>')
        tlabel = lbl["toggle_theme_dark"] if th == "light" else lbl["toggle_theme_light"]
        nav_parts.append(f'<a class="btn-link" href="{html.escape(theme_href, quote=True)}">{html.escape(tlabel, quote=True)}</a>')
    if sf:
        if source_chunks and source_chunks.get("ok"):
            nav_parts.append(f'<a class="btn-link primary" href="#full-source-doc">{html.escape(lbl["jump_source"], quote=True)}</a>')
        else:
            src_href = _build_viewer_href(
                "/source",
                dashboard_base=base,
                project=project,
                namespace=namespace,
                extra={"file": sf, "highlight": iid, "lang": lg, "theme": th},
                fragment=_safe_anchor_id(iid),
            )
            nav_parts.append(f'<a class="btn-link primary" href="{html.escape(src_href, quote=True)}">{html.escape(lbl["view_source"], quote=True)}</a>')

    badges = [
        f'<span class="badge">{html.escape(str(item.get("memory_kind") or "fact"), quote=True)}</span>',
        f'<span class="badge">{html.escape(str(meta.get("doc_type") or "knowledge"), quote=True)}</span>',
    ]
    if meta.get("source_pack"):
        badges.append(f'<span class="badge pack">pack:{html.escape(str(meta.get("source_pack")), quote=True)}</span>')
    if meta.get("source_id"):
        badges.append(f'<span class="badge pack">source:{html.escape(str(meta.get("source_id")), quote=True)}</span>')
    if any(str(lk.get("rel_type")) == "SUPERSEDES" and str(lk.get("direction")) == "inbound" for lk in links if isinstance(lk, Mapping)):
        badges.append(f'<span class="badge warn">{html.escape(lbl["superseded"], quote=True)}</span>')
    if any(str(lk.get("rel_type")) == "CONTRADICTS" for lk in links if isinstance(lk, Mapping)):
        badges.append(f'<span class="badge danger">{html.escape(lbl["active_contradiction"], quote=True)}</span>')

    links_html_parts: List[str] = []
    for lk in links:
        if not isinstance(lk, Mapping):
            continue
        pid = str(lk.get("peer_id") or "")
        peer_href = _build_viewer_href(
            f"/item/{urllib.parse.quote(pid, safe='')}",
            dashboard_base=base,
            project=project,
            namespace=namespace,
            extra=ui_extra,
        )
        direction = "→" if str(lk.get("direction")) == "outbound" else "←"
        reason = f" — {html.escape(str(lk.get('reason')), quote=True)}" if lk.get("reason") else ""
        links_html_parts.append(
            f'<div class="link-row">'
            f'<span class="badge">{html.escape(str(lk.get("rel_type") or "RELATED_TO"), quote=True)}</span> '
            f'{direction} <a href="{html.escape(peer_href, quote=True)}"><code>{html.escape(pid, quote=True)}</code></a> '
            f'<span class="sub">({html.escape(str(lk.get("peer_kind") or ""), quote=True)}){reason}</span>'
            f'<div class="sub" style="margin-top:4px;">{html.escape(str(lk.get("peer_preview") or ""), quote=True)}</div>'
            f"</div>"
        )
    links_section = (
        f'<section class="card"><h2 style="margin-top:0;font-size:15px;">{html.escape(lbl["relations"], quote=True)} ({len(links_html_parts)})</h2>'
        + "".join(links_html_parts)
        + "</section>"
        if links_html_parts
        else ""
    )

    embedded_source_html = ""
    if source_chunks and source_chunks.get("ok"):
        embedded_source_html = (
            '<section class="card" id="full-source-doc">'
            f'<h2 style="margin-top:0;font-size:15px;">{html.escape(lbl["reassembled_title"], quote=True)} ({int(source_chunks.get("total_chunks") or 0)} chunks)</h2>'
            + _render_source_chunks_body(
                source_chunks,
                project=project,
                namespace=namespace,
                highlight_id=iid,
                dashboard_base=base,
                local_anchor_only=offline_csp_meta,
                lang=lg,
                theme=th,
            )
            + "</section>"
        )

    csp_meta = (
        f'<meta http-equiv="Content-Security-Policy" content="{html.escape(_OFFLINE_META_CSP_HEADER, quote=True)}" />\n'
        if offline_csp_meta
        else ""
    )
    title_str = f"Mories Lite — {iid[:24]}"
    has_embedded_source = bool(source_chunks and source_chunks.get("ok"))
    return (
        f'<!doctype html>\n<html lang="{lg}" data-theme="{th}">\n<head>\n'
        "<meta charset=\"utf-8\" />\n"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\" />\n"
        f"{csp_meta}"
        f"<title>{html.escape(title_str, quote=True)}</title>\n"
        f"<style>{_STATIC_VIEW_CSS}</style>\n"
        "</head>\n<body>\n"
        "<header>\n"
        f'  <div><h1>{html.escape(lbl["rec_heading"], quote=True)}</h1><div class="sub">Item: {html.escape(iid, quote=True)} · Project: {html.escape(project, quote=True)}</div></div>\n'
        f'  <div class="nav-links">{"".join(nav_parts)}</div>\n'
        "</header>\n"
        "<main>\n"
        f'  <div class="notice"><strong>{html.escape(lbl["rec_notice_strong"], quote=True)}</strong> {html.escape(lbl["rec_notice_body"], quote=True)}</div>\n'
        "  <section class=\"card\">\n"
        f'    <div class="meta-bar">{"".join(badges)}</div>\n'
        f'    <div class="md-body">{_render_safe_markdown_html(content)}</div>\n'
        f'    <details><summary>{html.escape(lbl["verbatim_raw"], quote=True)} ({len(content)} chars)</summary>'
        f'<pre class="raw-pre">{html.escape(content, quote=True)}</pre></details>\n'
        "  </section>\n"
        "  <section class=\"card\">\n"
        f'    <h2 style="margin-top:0;font-size:15px;">{html.escape(lbl["provenance"], quote=True)}</h2>\n'
        f"    {_render_provenance_kv_html(item, project=project, namespace=namespace, dashboard_base=base, embedded_source_anchor=has_embedded_source, lang=lg, theme=th)}\n"
        "  </section>\n"
        f"  {links_section}\n"
        f"  {embedded_source_html}\n"
        "</main>\n</body>\n</html>\n"
    )


def _render_source_chunks_body(
    source_doc: Mapping[str, Any],
    *,
    project: str,
    namespace: str,
    highlight_id: str,
    dashboard_base: str,
    local_anchor_only: bool = False,
    lang: str = "en",
    theme: str = "dark",
) -> str:
    lg = _norm_lang(lang)
    th = _norm_theme(theme)
    lbl = _VIEW_LABELS[lg]
    chunks = source_doc.get("chunks") if isinstance(source_doc.get("chunks"), list) else []
    parts: List[str] = []
    if source_doc.get("chunks_truncated"):
        parts.append(
            f'<div class="notice">Showing first {len(chunks)} of {int(source_doc.get("total_chunks") or len(chunks))} stored chunks.</div>'
        )
    for idx, ch in enumerate(chunks, start=1):
        if not isinstance(ch, Mapping):
            continue
        cid = str(ch.get("item_id") or "")
        meta = ch.get("metadata") if isinstance(ch.get("metadata"), Mapping) else {}
        is_hl = bool(highlight_id and cid == highlight_id)
        is_sup = bool(ch.get("superseded_by_edge"))
        cls = "chunk-card"
        if is_hl:
            cls += " cited"
        if is_sup:
            cls += " superseded"
        anchor = _safe_anchor_id(cid)
        ls = meta.get("line_start")
        le = meta.get("line_end") or ls
        loc_badge = f"lines {ls}–{le}" if ls else f"chunk #{idx}"
        if meta.get("page"):
            loc_badge += f" · p.{meta.get('page')}"
        badges = [f'<span class="badge">{html.escape(loc_badge, quote=True)}</span>']
        badges.append(f'<span class="badge">{html.escape(str(ch.get("memory_kind") or "fact"), quote=True)}</span>')
        if is_hl:
            badges.append(f'<span class="badge cited">{html.escape(lbl["cited_chunk"], quote=True)}</span>')
        if is_sup:
            badges.append(f'<span class="badge warn">{html.escape(lbl["superseded"], quote=True)}</span>')
        if ch.get("has_active_contradiction"):
            badges.append(f'<span class="badge danger">{html.escape(lbl["contradicts"], quote=True)}</span>')
        if local_anchor_only:
            id_link = f'<a href="#{html.escape(anchor, quote=True)}"><code>{html.escape(cid, quote=True)}</code></a>'
        else:
            item_href = _build_viewer_href(
                f"/item/{urllib.parse.quote(cid, safe='')}",
                dashboard_base=dashboard_base,
                project=project,
                namespace=namespace,
                extra={"lang": lg, "theme": th},
            )
            id_link = f'<a href="{html.escape(item_href, quote=True)}"><code>{html.escape(cid, quote=True)}</code></a>'
        content = str(ch.get("content") or "")
        parts.append(
            f'<article class="{cls}" id="{html.escape(anchor, quote=True)}">'
            f'<div class="meta-bar">{"".join(badges)}<span>{id_link}</span>'
            f'<span>{html.escape(str(ch.get("valid_time") or "")[:19], quote=True)}</span></div>'
            f'<div class="md-body">{_render_safe_markdown_html(content)}</div>'
            f'<details><summary>{html.escape(lbl["verbatim_chunk"], quote=True)}</summary><pre class="raw-pre">{html.escape(content, quote=True)}</pre></details>'
            "</article>"
        )
    return "\n".join(parts)


def render_source_html(
    source_doc: Mapping[str, Any],
    *,
    project: str = "personal",
    namespace: str = "default",
    highlight_id: str = "",
    dashboard_base: str = "",
    offline_csp_meta: bool = False,
    lang: str = "en",
    theme: str = "dark",
) -> str:
    """Render all stored SQLite chunks sharing `source_file` in document order."""
    base = _validate_dashboard_base(dashboard_base)
    lg = _norm_lang(lang)
    th = _norm_theme(theme)
    lbl = _VIEW_LABELS[lg]
    sf = str(source_doc.get("source_file") or "")
    total = int(source_doc.get("total_chunks") or 0)
    dash_href = _build_viewer_href("/", dashboard_base=base, project=project, namespace=namespace, extra={"lang": lg, "theme": th})
    nav_parts = [f'<a class="btn-link" href="{html.escape(dash_href, quote=True)}">{html.escape(lbl["dashboard"], quote=True)}</a>']
    if not offline_csp_meta:
        alt_lang = "en" if lg == "ko" else "ko"
        alt_theme = "dark" if th == "light" else "light"
        lang_href = _build_viewer_href(
            "/source",
            dashboard_base=base,
            project=project,
            namespace=namespace,
            extra={"file": sf, "highlight": highlight_id, "lang": alt_lang, "theme": th},
        )
        theme_href = _build_viewer_href(
            "/source",
            dashboard_base=base,
            project=project,
            namespace=namespace,
            extra={"file": sf, "highlight": highlight_id, "lang": lg, "theme": alt_theme},
        )
        nav_parts.append(f'<a class="btn-link" href="{html.escape(lang_href, quote=True)}">{html.escape(lbl["toggle_lang"], quote=True)}</a>')
        tlabel = lbl["toggle_theme_dark"] if th == "light" else lbl["toggle_theme_light"]
        nav_parts.append(f'<a class="btn-link" href="{html.escape(theme_href, quote=True)}">{html.escape(tlabel, quote=True)}</a>')
    csp_meta = (
        f'<meta http-equiv="Content-Security-Policy" content="{html.escape(_OFFLINE_META_CSP_HEADER, quote=True)}" />\n'
        if offline_csp_meta
        else ""
    )
    body = _render_source_chunks_body(
        source_doc,
        project=project,
        namespace=namespace,
        highlight_id=highlight_id,
        dashboard_base=base,
        local_anchor_only=offline_csp_meta,
        lang=lg,
        theme=th,
    )
    return (
        f'<!doctype html>\n<html lang="{lg}" data-theme="{th}">\n<head>\n'
        "<meta charset=\"utf-8\" />\n"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\" />\n"
        f"{csp_meta}"
        f"<title>Mories Lite Source — {html.escape(sf, quote=True)}</title>\n"
        f"<style>{_STATIC_VIEW_CSS}</style>\n"
        "</head>\n<body>\n"
        "<header>\n"
        f'  <div><h1>{html.escape(lbl["src_heading"], quote=True)}</h1><div class="sub">{html.escape(sf, quote=True)} · {total} chunk(s) · Project: {html.escape(project, quote=True)}</div></div>\n'
        f'  <div class="nav-links">{"".join(nav_parts)}</div>\n'
        "</header>\n"
        "<main>\n"
        f'  <div class="notice"><strong>{html.escape(lbl["src_notice_strong"], quote=True)}</strong> {html.escape(lbl["src_notice_body"], quote=True)}</div>\n'
        f"  {body}\n"
        "</main>\n</body>\n</html>\n"
    )


def _render_not_found_html(
    title: str,
    detail: str,
    *,
    project: str = "personal",
    namespace: str = "default",
    lang: str = "en",
    theme: str = "dark",
) -> str:
    lg = _norm_lang(lang)
    th = _norm_theme(theme)
    lbl = _VIEW_LABELS[lg]
    dash_href = _build_viewer_href("/", dashboard_base="", project=project, namespace=namespace, extra={"lang": lg, "theme": th})
    return (
        f'<!doctype html>\n<html lang="{lg}" data-theme="{th}">\n<head>\n'
        "<meta charset=\"utf-8\" />\n"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\" />\n"
        f"<title>{html.escape(title, quote=True)}</title>\n"
        f"<style>{_STATIC_VIEW_CSS}</style>\n"
        "</head>\n<body>\n"
        "<header>\n"
        f"  <div><h1>{html.escape(title, quote=True)}</h1></div>\n"
        f'  <div class="nav-links"><a class="btn-link" href="{html.escape(dash_href, quote=True)}">{html.escape(lbl["dashboard"], quote=True)}</a></div>\n'
        "</header>\n"
        "<main>\n"
        f'  <section class="card"><p>{html.escape(detail, quote=True)}</p></section>\n'
        "</main>\n</body>\n</html>\n"
    )


_DASHBOARD_HTML = """<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Mories Lite — Local Memory Dashboard</title>
<style>
  :root {
    --bg: #0f172a; --panel: #1e293b; --panel-2: #0b1220; --border: #334155;
    --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #34d399;
    --warn: #fbbf24; --danger: #f87171; --chip: #1e3a5f; --chip-text: #bae6fd;
    --chip-border: #0369a1; --pack-bg: #312e81; --pack-text: #c7d2fe; --pack-border: #4f46e5;
    --head-text: #f8fafc; --cmd-bg: #0b1220; --cmd-text: #e0f2fe; --meta-bg: #0f172a;
    --svg-bg: #0b1220; --svg-node-hit: #0284c7; --svg-node-nb: #7c3aed; --svg-node-sup: #64748b;
  }
  :root[data-theme="light"] {
    --bg: #f8fafc; --panel: #ffffff; --panel-2: #f1f5f9; --border: #cbd5e1;
    --text: #0f172a; --muted: #475569; --accent: #0284c7; --ok: #059669;
    --warn: #d97706; --danger: #dc2626; --chip: #e0f2fe; --chip-text: #0369a1;
    --chip-border: #7dd3fc; --pack-bg: #eef2ff; --pack-text: #4338ca; --pack-border: #818cf8;
    --head-text: #0f172a; --cmd-bg: #f1f5f9; --cmd-text: #0f172a; --meta-bg: #f8fafc;
    --svg-bg: #f8fafc; --svg-node-hit: #0284c7; --svg-node-nb: #7c3aed; --svg-node-sup: #94a3b8;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 20px; border-bottom: 1px solid var(--border); background: var(--panel-2); }
  header h1 { margin: 0; font-size: 18px; letter-spacing: 0.2px; color: var(--head-text); }
  header .sub { color: var(--muted); font-size: 12px; }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  select, input, button { background: var(--panel); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 13px; }
  button { cursor: pointer; background: #0284c7; border-color: #0284c7; color: #fff; font-weight: 600; }
  button:hover { background: #0369a1; }
  button.secondary { background: var(--panel); border-color: var(--border); color: var(--text); font-weight: 500; }
  button.secondary:hover { border-color: var(--accent); }
  main { max-width: 1240px; margin: 0 auto; padding: 18px 20px 48px; }
  .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }
  .kpi-label { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.4px; }
  .kpi-val { font-size: 26px; font-weight: 700; margin-top: 4px; }
  .kpi-val.ok { color: var(--ok); }
  .kpi-val.warn { color: var(--warn); }
  .search-bar { display: grid; grid-template-columns: 1fr auto auto auto auto auto; gap: 8px; margin-bottom: 14px; }
  @media (max-width: 900px) { .search-bar { grid-template-columns: 1fr 1fr; } }
  .split { display: grid; grid-template-columns: 2fr 1fr; gap: 16px; }
  @media (max-width: 960px) { .split { grid-template-columns: 1fr; } }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .chip { background: var(--chip); color: var(--chip-text); border-radius: 999px; padding: 2px 9px; font-size: 11px; cursor: pointer; border: 1px solid var(--chip-border); }
  .chip.pack { background: var(--pack-bg); color: var(--pack-text); border-color: var(--pack-border); }
  .item { background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin-bottom: 10px; }
  .item.selected { border-color: var(--accent); box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.35); }
  .item-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); margin-bottom: 6px; }
  .item-head-left { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .item-sel { display: inline-flex; align-items: center; gap: 5px; cursor: pointer; color: var(--accent); font-weight: 600; }
  .item-sel input[type="checkbox"] { width: 15px; height: 15px; margin: 0; accent-color: var(--accent); cursor: pointer; }
  .item-content { white-space: pre-wrap; word-break: break-word; font-size: 13.5px; }
  .prov { margin-top: 8px; padding-top: 6px; border-top: 1px dashed var(--border); font-size: 12px; color: var(--muted); }
  .inline-link { color: var(--accent); text-decoration: none; }
  .inline-link:hover { text-decoration: underline; }
  .meta-box { margin-top: 6px; background: var(--meta-bg); border: 1px solid var(--border); border-radius: 6px; padding: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; white-space: pre-wrap; }
  h2 { font-size: 15px; margin: 0 0 10px; color: var(--head-text); }
  .muted { color: var(--muted); font-size: 13px; }
  .warn-text { color: var(--warn); font-size: 12px; }
  .rel-tag { color: var(--accent); font-weight: 600; font-size: 11px; }
  .tabs { display: flex; gap: 8px; margin-bottom: 12px; flex-wrap: wrap; }
  .tab-btn { background: var(--panel-2); border: 1px solid var(--border); color: var(--muted); padding: 6px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 600; }
  .tab-btn.active { background: #0284c7; border-color: #0284c7; color: #fff; }
  .pack-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 8px; margin-bottom: 10px; }
  .pack-field { display: flex; flex-direction: column; gap: 4px; }
  .pack-field label { font-size: 11.5px; color: var(--muted); }
  .check-row { display: flex; flex-wrap: wrap; gap: 14px; margin: 8px 0 10px; font-size: 12.5px; }
  .check-row label { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .check-row input[type="checkbox"] { width: 15px; height: 15px; margin: 0; accent-color: var(--accent); cursor: pointer; }
  .chip.active-filter { background: #0284c7; color: #fff; border-color: #38bdf8; }
  .cmd-wrap { margin-top: 8px; }
  .cmd-head { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 4px; }
  .cmd-box { margin: 0; background: var(--cmd-bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; white-space: pre-wrap; word-break: break-all; color: var(--cmd-text); }
  .sel-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 10px; padding: 8px 10px; background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; font-size: 12.5px; }
  .graph-wrap { background: var(--svg-bg); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
  .graph-svg { width: 100%; height: 340px; display: block; }
  .graph-legend { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11.5px; color: var(--muted); margin-bottom: 8px; align-items: center; }
  .lg-dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 4px; vertical-align: middle; }
</style>
</head>
<body>
<header>
  <div>
    <h1 data-i18n="app_title">Mories Lite — Local Memory Dashboard</h1>
    <div class="sub" data-i18n="app_sub">Read-Only · Loopback Only · Zero External CDN · Bilingual BM25 + Bi-Temporal C3</div>
  </div>
  <div class="controls">
    <span id="roBadge" class="chip" style="display:none;cursor:default;"></span>
    <label class="sub" for="projectSel" data-i18n="project_label">Project:</label>
    <select id="projectSel"></select>
    <button class="secondary" id="copySwitchBtn" type="button" data-i18n="switch_prompt_btn">Copy Switch-DB Prompt</button>
    <button class="secondary" id="refreshBtn" type="button" data-i18n="refresh_btn">Refresh</button>
    <button class="secondary" id="langBtn" type="button">한국어</button>
    <button class="secondary" id="themeBtn" type="button">Light</button>
  </div>
</header>
<main>
  <section class="grid-kpi" id="kpiGrid"></section>

  <section class="card" style="margin-bottom:16px;">
    <h2 data-i18n="search_heading">Search Memory &amp; Related Graph</h2>
    <div class="search-bar" id="searchBox">
      <input id="qInput" type="search" placeholder="Search EN/KO, DOI, patent ID, formula, #tag, attribute..." autocomplete="off" />
      <select id="docTypeSel">
        <option value="">All doc_type</option>
        <option value="paper">paper</option>
        <option value="patent">patent</option>
        <option value="report">report</option>
        <option value="decision">decision</option>
        <option value="knowledge">knowledge</option>
        <option value="history">history</option>
        <option value="log">log</option>
      </select>
      <select id="kindSel">
        <option value="">All kind</option>
        <option value="decision">decision</option>
        <option value="fact">fact</option>
        <option value="synthesis">synthesis</option>
        <option value="experience">experience</option>
      </select>
      <select id="c3Sel">
        <option value="prune_and_hydrate" selected>C3: prune_and_hydrate</option>
        <option value="prune">C3: prune</option>
        <option value="off">C3: off (show all)</option>
      </select>
      <select id="hopSel">
        <option value="1" selected>Graph: 1-hop</option>
        <option value="2">Graph: 2-hop</option>
        <option value="0">Graph: off</option>
      </select>
      <button id="searchBtn" type="button" data-i18n="search_btn">Search</button>
    </div>
    <div class="controls" style="margin-bottom:8px;">
      <span class="sub" data-i18n="active_tag_label">Active tag filter:</span>
      <input id="tagInput" type="text" placeholder="e.g. pack:company-rd" style="width:200px;" />
      <button class="secondary" id="clearTagBtn" type="button" data-i18n="clear_btn">Clear</button>
    </div>
    <div id="searchStatus" class="muted"></div>
  </section>

  <section class="card" style="margin-bottom:16px;" id="graphSection">
    <div class="cmd-head">
      <h2 id="graphTitle" style="margin:0;" data-i18n="graph_heading">Knowledge Graph Visualization (Click any node to inspect DB record)</h2>
      <span id="graphMeta" class="sub"></span>
    </div>
    <div class="graph-legend" id="graphLegend"></div>
    <div class="graph-wrap" id="graphCanvasWrap"></div>
  </section>

  <section class="card" style="margin-bottom:16px;" id="packComposerSection">
    <h2 data-i18n="composer_heading">Knowledge Pack Share, Import &amp; Vault Migration (Human Selects &rarr; Agent Executes)</h2>
    <div class="sub" style="margin-bottom:10px;" data-i18n="composer_sub">Dashboard stays strictly Read-Only (zero write endpoints). Select items, packs, or local Obsidian / LLM-Wiki / R&amp;D folders here, then copy the verified CLI command or Agent prompt.</div>
    <div class="tabs">
      <button class="tab-btn active" id="tabExportBtn" type="button" data-i18n="tab_export">Export Pack (pack create)</button>
      <button class="tab-btn" id="tabImportBtn" type="button" data-i18n="tab_import">Import Pack (pack verify / install)</button>
      <button class="tab-btn" id="tabMigrateBtn" type="button" data-i18n="tab_migrate">Migrate Docs / Vault (Obsidian · LLM-Wiki · R&amp;D)</button>
      <button class="tab-btn" id="tabSyncBtn" type="button" data-i18n="tab_sync">Sync Multi-Wiki (Local · GitHub · S3)</button>
    </div>

    <div id="packExportPane">
      <div class="pack-grid">
        <div class="pack-field">
          <label for="pkName">Pack Name (slug)</label>
          <input id="pkName" type="text" value="shared-knowledge" placeholder="e.g. company-battery-rd" />
        </div>
        <div class="pack-field">
          <label for="pkOut">Output Directory</label>
          <input id="pkOut" type="text" value="./shared-knowledge-pack" placeholder="./my-pack" />
        </div>
        <div class="pack-field">
          <label for="pkFmt">Artifact Format</label>
          <select id="pkFmt">
            <option value="sqlite" selected>sqlite (pack.db, VACUUM single file)</option>
            <option value="json_bundle">json_bundle (pack.bundle.json)</option>
          </select>
        </div>
        <div class="pack-field">
          <label for="pkTitle">Pack Title (optional)</label>
          <input id="pkTitle" type="text" placeholder="e.g. Team Battery R&amp;D Pack" />
        </div>
        <div class="pack-field">
          <label for="pkIncTags">Filter by Item Tags (comma-separated)</label>
          <input id="pkIncTags" type="text" placeholder="e.g. battery,nmc811" />
        </div>
      </div>
      <div class="sub">Filter by doc_type (click to toggle, empty = all):</div>
      <div class="chips" id="pkDocTypeChips"></div>
      <div class="check-row">
        <label><input id="pkIncExp" type="checkbox" /> Include project logs (<code>experience</code>) — excluded by default</label>
        <label><input id="pkIncWs" type="checkbox" /> Include <code>working_state</code> checkpoints — excluded by default</label>
        <label><input id="pkExSup" type="checkbox" /> Exclude superseded history</label>
        <label><input id="pkExExt" type="checkbox" /> Exclude imported external packs</label>
        <label><input id="pkReadOnly" type="checkbox" checked /> Mark pack <code>--read-only</code> (prevents receiver agents from mutating reference DB)</label>
        <label><input id="pkEncrypt" type="checkbox" /> Encrypt artifact (<code>--encrypt</code>, AES-256-GCM <code>pack.db.enc</code>; requires <code>mories-lite[crypto]</code>)</label>
      </div>
      <div id="pkSelInfo" class="muted"></div>
      <div id="pkExportWarn" class="warn-text"></div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Generated CLI Command (safe single-quoted)</span>
          <button class="secondary" id="copyExportCmdBtn" type="button">Copy CLI</button>
        </div>
        <pre class="cmd-box" id="pkExportCmd"></pre>
      </div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Agent Instruction Prompt (paste to Claude Code / Codex / Cursor)</span>
          <button id="copyExportPromptBtn" type="button">Copy Agent Prompt</button>
        </div>
        <pre class="cmd-box" id="pkExportPrompt"></pre>
      </div>
    </div>

    <div id="packImportPane" style="display:none;">
      <div class="pack-grid">
        <div class="pack-field" style="grid-column: span 2;">
          <label for="pkImpSrc">GitHub Repo / Pack URL (https://) or Local Pack Path</label>
          <input id="pkImpSrc" type="text" placeholder="https://github.com/your-org/company-rd-pack" />
        </div>
        <div class="pack-field">
          <label for="pkImpName" data-i18n="imp_name_lbl">Pack Name Override (optional)</label>
          <input id="pkImpName" type="text" placeholder="auto from manifest.json" />
        </div>
        <div class="pack-field">
          <label for="pkImpAsProj" data-i18n="imp_asproj_lbl">Install as Isolated New Project DB (--as-project, optional)</label>
          <input id="pkImpAsProj" type="text" placeholder="e.g. team-rd-pack (leave blank to merge)" />
        </div>
        <div class="pack-field">
          <label for="pkImpSha" data-i18n="imp_sha_lbl">SHA-256 Pin (optional; required for raw remote .db)</label>
          <input id="pkImpSha" type="text" placeholder="64-char hex sha256" />
        </div>
      </div>
      <div class="check-row">
        <label><input id="pkImpDry" type="checkbox" checked /> Verify &amp; <code>--dry-run</code> preview before live install (Recommended)</label>
        <label><input id="pkImpNoWs" type="checkbox" /> Skip imported <code>working_state</code> checkpoints (<code>--no-working-states</code>)</label>
      </div>
      <div id="pkImportWarn" class="warn-text"></div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Generated Safe Import Commands</span>
          <button class="secondary" id="copyImportCmdBtn" type="button">Copy CLI</button>
        </div>
        <pre class="cmd-box" id="pkImportCmd"></pre>
      </div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Agent Instruction Prompt (paste to Claude Code / Codex / Cursor)</span>
          <button id="copyImportPromptBtn" type="button">Copy Agent Prompt</button>
        </div>
        <pre class="cmd-box" id="pkImportPrompt"></pre>
      </div>
    </div>

    <div id="packMigratePane" style="display:none;">
      <div class="pack-grid">
        <div class="pack-field" style="grid-column: span 2;">
          <label for="migSrc">Obsidian Vault / LLM-Wiki / R&amp;D Folder Path (or Neo4j Graph File)</label>
          <div class="controls">
            <input id="migSrc" type="text" style="flex:1; min-width:220px;" placeholder="./my-obsidian-vault or /Users/you/Documents/Vault" />
            <button class="secondary" id="migPickBtn" type="button">Pick Local Folder (Preview)</button>
            <input id="migDirPicker" type="file" webkitdirectory multiple style="display:none;" />
          </div>
        </div>
        <div class="pack-field">
          <label for="migProfile">Source Structure / Profile</label>
          <select id="migProfile">
            <option value="obsidian" selected>obsidian (Obsidian Vault · [[WikiLink]] · YAML)</option>
            <option value="llm-wiki">llm-wiki (LLM-Wiki · index.md · structured notes)</option>
            <option value="rd">rd (R&amp;D / General .md/.txt · tables · LaTeX · citations)</option>
            <option value="claude-md">claude-md (CLAUDE.md / AGENTS.md -> blocked_paths)</option>
            <option value="neo4j-graph">neo4j-graph (Offline Neo4j APOC JSONL / GraphML)</option>
          </select>
        </div>
        <div class="pack-field">
          <label for="migKind">Default memory_kind</label>
          <select id="migKind">
            <option value="fact" selected>fact (default knowledge)</option>
            <option value="decision">decision (canonical specs/rules)</option>
            <option value="experience">experience (logs/history)</option>
          </select>
        </div>
        <div class="pack-field">
          <label for="migWikiOut">Optional Clean Wiki Output Dir (--wiki-out)</label>
          <input id="migWikiOut" type="text" placeholder="e.g. ./clean-memory-wiki" />
        </div>
        <div class="pack-field">
          <label for="migGraphOut">Optional Graph Export File (--graph-out)</label>
          <input id="migGraphOut" type="text" placeholder="e.g. ./knowledge_graph.cypher" />
        </div>
        <div class="pack-field">
          <label for="migGraphFmt">Graph Export Format</label>
          <select id="migGraphFmt">
            <option value="cypher" selected>cypher (.cypher)</option>
            <option value="graphml">graphml (.graphml)</option>
            <option value="jsonld">jsonld (.jsonld)</option>
          </select>
        </div>
      </div>
      <div class="check-row">
        <label><input id="migDry" type="checkbox" checked /> Run <code>--dry-run</code> scan first (Recommended)</label>
        <label><input id="migAutoRel" type="checkbox" checked /> Auto-link <code>RELATED_TO</code> graph edges</label>
        <label><input id="migAutoConflict" type="checkbox" /> Auto-link <code>CONTRADICTS</code> edges on 0-LLM conflicts (<code>--auto-link</code>)</label>
      </div>
      <div id="migPickInfo" class="muted"></div>
      <div id="migWarn" class="warn-text"></div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Generated 0-LLM Migration Commands</span>
          <button class="secondary" id="copyMigCmdBtn" type="button">Copy CLI</button>
        </div>
        <pre class="cmd-box" id="migCmd"></pre>
      </div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Agent Instruction Prompt (paste to Claude Code / Codex / Cursor)</span>
          <button id="copyMigPromptBtn" type="button">Copy Agent Prompt</button>
        </div>
        <pre class="cmd-box" id="migPrompt"></pre>
      </div>
    </div>

    <div id="packSyncPane" style="display:none;">
      <div class="pack-grid">
        <div class="pack-field">
          <label for="syncId">Source Name (slug)</label>
          <input id="syncId" type="text" value="team-wiki" placeholder="e.g. rd-wiki, eng-github, minio-kb" />
        </div>
        <div class="pack-field" style="grid-column: span 2;">
          <label for="syncUri">Wiki URI (Local folder, github://owner/repo@main/docs, or s3://bucket/prefix)</label>
          <input id="syncUri" type="text" placeholder="github://org/llm-wiki@main/docs  or  s3://bucket/wiki  or  ~/Obsidian/Vault" />
        </div>
        <div class="pack-field">
          <label for="syncProfile">Wiki Profile</label>
          <select id="syncProfile">
            <option value="obsidian" selected>obsidian</option>
            <option value="llm-wiki">llm-wiki</option>
            <option value="rd">rd (.md/.txt + tables/LaTeX)</option>
            <option value="claude-md">claude-md</option>
          </select>
        </div>
        <div class="pack-field">
          <label for="syncInterval">Watch Interval (sec)</label>
          <input id="syncInterval" type="text" value="300" placeholder="300" />
        </div>
        <div class="pack-field">
          <label for="syncAuthRef">Optional Auth Env Var / 0600 Creds Path (zero raw tokens!)</label>
          <input id="syncAuthRef" type="text" placeholder="GITHUB_TOKEN  or  ~/.mories/lite/keys/gh.token" />
        </div>
        <div class="pack-field">
          <label for="syncEndpoint">Optional Custom HTTPS Endpoint (MinIO / R2 / GHES)</label>
          <input id="syncEndpoint" type="text" placeholder="e.g. https://minio.corp.internal" />
        </div>
      </div>
      <div class="check-row">
        <label><input id="syncWatchChk" type="checkbox" checked /> Include <code>mories-lite watch start</code> (zero-write idle watcher)</label>
        <label><input id="syncPrivateChk" type="checkbox" /> <code>--allow-private-endpoint</code> (corporate RFC1918 MinIO; IMDS still blocked)</label>
      </div>
      <div id="syncWarn" class="warn-text"></div>
      <div class="cmd-wrap">
        <div class="cmd-head">
          <span class="sub">Generated 0-LLM Multi-Wiki Sync CLI Commands</span>
          <button class="secondary" id="copySyncCmdBtn" type="button">Copy CLI</button>
        </div>
        <pre class="cmd-box" id="syncCmd"></pre>
      </div>
    </div>
  </section>

  <div class="split">
    <div>
      <section class="card" style="margin-bottom:16px;">
        <h2 id="resultsTitle" data-i18n="recent_heading">Recent Active Memories</h2>
        <div class="sel-bar" id="selBar">
          <span id="selCountText">Selected for Pack: 0 items</span>
          <div class="controls">
            <button class="secondary" id="selVisibleBtn" type="button" data-i18n="sel_visible_btn">Select Visible</button>
            <button class="secondary" id="clearSelBtn" type="button" data-i18n="clear_sel_btn">Clear Selection</button>
          </div>
        </div>
        <div id="resultsList"></div>
      </section>
      <section class="card" id="relatedSection" style="display:none;">
        <h2 data-i18n="related_heading">Related Knowledge Graph (1–2 Hop Neighbors)</h2>
        <div id="relatedList"></div>
      </section>
    </div>
    <div>
      <section class="card" style="margin-bottom:16px;">
        <h2 data-i18n="dist_heading">Distribution &amp; Shared Packs</h2>
        <div id="distBox" class="muted"></div>
        <div style="margin-top:10px;" class="sub" data-i18n="packs_sub">Shared Packs (click to filter)</div>
        <div class="chips" id="packsBox"></div>
        <div style="margin-top:10px;" class="sub" data-i18n="tags_sub">Top Tags (click to filter)</div>
        <div class="chips" id="tagsBox"></div>
      </section>
      <section class="card" style="margin-bottom:16px;">
        <h2 data-i18n="synced_sources_heading">Synced Wiki Sources (0-LLM)</h2>
        <div id="syncSourcesBox" class="muted"></div>
      </section>
      <section class="card" style="margin-bottom:16px;">
        <h2 data-i18n="conflicts_heading">0-LLM Conflict Audit</h2>
        <div id="conflictsBox" class="muted"></div>
      </section>
      <section class="card">
        <h2 data-i18n="ws_heading">Working State Checkpoints</h2>
        <div id="wsBox" class="muted"></div>
      </section>
    </div>
  </div>
</main>
<script src="/app.js"></script>
</body>
</html>
"""

_DASHBOARD_JS = """(function() {
  "use strict";
  const el = (id) => document.getElementById(id);
  const mk = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };
  const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); };

  const _initParams = new URLSearchParams(window.location.search || "");
  const _rawInitProj = (_initParams.get("project") || "").trim();
  const _rawInitNs = (_initParams.get("namespace") || "").trim();
  const _rawInitLang = (_initParams.get("lang") || "").trim().toLowerCase();
  const _rawInitTheme = (_initParams.get("theme") || "").trim().toLowerCase();
  let currentProject = (/^[a-z0-9][a-z0-9_-]{0,63}$/.test(_rawInitProj) ? _rawInitProj : "");
  let currentNamespace = (/^[A-Za-z0-9_./:-]{1,68}$/.test(_rawInitNs) && !_rawInitNs.includes("..") ? _rawInitNs : "default");
  let currentLang = "en";
  let currentTheme = "dark";
  let lastGraphData = null;
  try {
    const savedLang = localStorage.getItem("mories_lite_lang") || "";
    const navKo = (navigator.language || "").toLowerCase().startsWith("ko");
    currentLang = _rawInitLang.startsWith("ko") ? "ko" : (_rawInitLang.startsWith("en") ? "en" : (savedLang === "ko" || (!savedLang && navKo) ? "ko" : "en"));
    const savedTheme = localStorage.getItem("mories_lite_theme") || "";
    currentTheme = (_rawInitTheme === "light" || _rawInitTheme === "dark") ? _rawInitTheme : (savedTheme === "light" ? "light" : "dark");
  } catch (_e) {}

  const I18N = {
    en: {
      app_title: "Mories Lite — Local Memory Dashboard",
      app_sub: "Read-Only · Loopback Only · Zero External CDN · Bilingual BM25 + Bi-Temporal C3",
      project_label: "Project:",
      switch_prompt_btn: "Copy Switch-DB Prompt",
      refresh_btn: "Refresh",
      search_heading: "Search Memory & Related Graph",
      search_placeholder: "Search EN/KO, DOI, patent ID, formula, #tag, attribute...",
      search_btn: "Search",
      active_tag_label: "Active tag filter:",
      clear_btn: "Clear",
      graph_heading: "Knowledge Graph Visualization (Click any node to inspect DB record)",
      composer_heading: "Knowledge Pack Share, Import & Vault Migration (Human Selects → Agent Executes)",
      composer_sub: "Dashboard stays strictly Read-Only (zero write endpoints). Select items, packs, or local Obsidian / LLM-Wiki / R&D folders here, then copy the verified CLI command or Agent prompt.",
      tab_export: "Export Pack (pack create)",
      tab_import: "Import Pack (pack verify / install)",
      tab_migrate: "Migrate Docs / Vault (Obsidian · LLM-Wiki · R&D)",
      tab_sync: "Sync Multi-Wiki (Local · GitHub · S3)",
      synced_sources_heading: "Synced Wiki Sources (0-LLM)",
      no_synced_sources: "No synced wiki sources registered for this project yet (use the Sync Multi-Wiki tab or `mories-lite source add`).",
      imp_name_lbl: "Pack Name Override (optional)",
      imp_asproj_lbl: "Install as Isolated New Project DB (--as-project, optional)",
      imp_sha_lbl: "SHA-256 Pin (optional; required for raw remote .db)",
      recent_heading: "Recent Active Memories",
      sel_visible_btn: "Select Visible",
      clear_sel_btn: "Clear Selection",
      related_heading: "Related Knowledge Graph (1–2 Hop Neighbors)",
      dist_heading: "Distribution & Shared Packs",
      packs_sub: "Shared Packs (click to filter)",
      tags_sub: "Top Tags (click to filter)",
      conflicts_heading: "0-LLM Conflict Audit",
      ws_heading: "Working State Checkpoints",
      kpi_active: "Current Active",
      kpi_sup: "Superseded (History)",
      kpi_rels: "Graph Relations",
      kpi_packs: "Shared Packs",
      kpi_conflicts: "0-LLM Conflicts",
      kpi_epoch: "Epoch",
      graph_empty: "No graph edges connecting the current nodes yet (use `mories-lite pipeline` or `link_relation` to link RELATED_TO / SUPERSEDES / CONTRADICTS).",
      graph_no_nodes: "No memories to visualize in this database yet.",
      lg_hit: "Search Hit / Active",
      lg_nb: "1–2 Hop Neighbor",
      lg_sup: "Superseded",
      lg_rel: "RELATED_TO",
      lg_sup_e: "SUPERSEDES",
      lg_con_e: "CONTRADICTS",
      no_packs: "No installed external packs yet (use the Import Pack tab or `mories-lite pack install`).",
      no_conflicts: "0 active conflicts detected.",
      no_ws: "No working_state topics recorded.",
      no_matches: "No matching memories found.",
      lang_btn: "한국어",
      theme_to_light: "Light",
      theme_to_dark: "Dark",
    },
    ko: {
      app_title: "Mories Lite — 로컬 기억 대시보드",
      app_sub: "읽기 전용 · 루프백 전용 · 외부 CDN 0개 · 한영 BM25 + 이중시간 C3",
      project_label: "기억 DB:",
      switch_prompt_btn: "메인 DB 전환 프롬프트 복사",
      refresh_btn: "새로고침",
      search_heading: "기억 검색 및 지식 그래프",
      search_placeholder: "한국어/영어, DOI, 특허번호, 수식, #태그, 속성 검색...",
      search_btn: "검색",
      active_tag_label: "태그 필터:",
      clear_btn: "초기화",
      graph_heading: "지식 그래프 시각화 (노드 클릭 시 SQLite DB 원문 열기)",
      composer_heading: "지식 팩 공유 · 가져오기 · 볼트 마이그레이션 (사람이 선택 → 에이전트가 실행)",
      composer_sub: "대시보드는 엄격히 읽기 전용(쓰기 API 0개)을 유지합니다. 여기서 항목·팩·로컬 폴더를 선택해 안전한 CLI 명령이나 에이전트 프롬프트를 복사하세요.",
      tab_export: "팩 내보내기 (pack create)",
      tab_import: "팩 가져오기 (GitHub / 로컬)",
      tab_migrate: "문서 / 볼트 마이그레이션 (Obsidian · LLM-Wiki · R&D)",
      tab_sync: "멀티 위키 자동 동기화 (로컬 · GitHub · S3)",
      synced_sources_heading: "동기화 중인 위키 소스 (0-LLM)",
      no_synced_sources: "이 프로젝트에 등록된 자동 동기화 위키가 없습니다 (멀티 위키 자동 동기화 탭 또는 `mories-lite source add` 사용).",
      imp_name_lbl: "팩 이름 지정 (선택)",
      imp_asproj_lbl: "독립 신규 프로젝트 DB로 설치 (--as-project, 선택)",
      imp_sha_lbl: "SHA-256 핀 (선택; 원격 .db 직접 지정 시 필수)",
      recent_heading: "최근 활성 기억",
      sel_visible_btn: "현재 목록 전체 선택",
      clear_sel_btn: "선택 해제",
      related_heading: "연결된 이웃 기억 (1–2 Hop)",
      dist_heading: "기억 분포 및 설치된 지식 팩",
      packs_sub: "설치된 지식 팩 (클릭해 필터링)",
      tags_sub: "상위 태그 (클릭해 필터링)",
      conflicts_heading: "0-LLM 모순 감사",
      ws_heading: "작업 상태 체크포인트 (Working State)",
      kpi_active: "현재 활성 기억",
      kpi_sup: "대체된 구버전",
      kpi_rels: "그래프 관계",
      kpi_packs: "공유 지식 팩",
      kpi_conflicts: "0-LLM 모순",
      kpi_epoch: "에포크",
      graph_empty: "현재 표시된 기억들 사이에 연결된 그래프 엣지가 없습니다 (`mories-lite pipeline` 또는 `link_relation`으로 RELATED_TO / SUPERSEDES / CONTRADICTS를 연결할 수 있습니다).",
      graph_no_nodes: "이 기억 DB에 아직 시각화할 기억이 없습니다.",
      lg_hit: "검색 히트 / 활성",
      lg_nb: "1–2 Hop 이웃",
      lg_sup: "구버전(대체됨)",
      lg_rel: "RELATED_TO",
      lg_sup_e: "SUPERSEDES",
      lg_con_e: "CONTRADICTS",
      no_packs: "설치된 외부 지식 팩이 없습니다 (팩 가져오기 탭 또는 `mories-lite pack install` 사용).",
      no_conflicts: "감지된 활성 모순이 0건입니다.",
      no_ws: "기록된 작업 상태(working_state) 토픽이 없습니다.",
      no_matches: "일치하는 기억이 없습니다.",
      lang_btn: "EN",
      theme_to_light: "라이트",
      theme_to_dark: "다크",
    },
  };
  function tr(key) { return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key; }
  function applyTheme() {
    document.documentElement.setAttribute("data-theme", currentTheme);
    el("themeBtn").textContent = currentTheme === "light" ? tr("theme_to_dark") : tr("theme_to_light");
    try { localStorage.setItem("mories_lite_theme", currentTheme); } catch (_e) {}
    if (lastGraphData) renderKnowledgeGraph(lastGraphData);
  }
  function applyI18n() {
    document.documentElement.setAttribute("lang", currentLang);
    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const k = node.getAttribute("data-i18n");
      if (k) node.textContent = tr(k);
    });
    el("qInput").placeholder = tr("search_placeholder");
    el("langBtn").textContent = tr("lang_btn");
    el("themeBtn").textContent = currentTheme === "light" ? tr("theme_to_dark") : tr("theme_to_light");
    try { localStorage.setItem("mories_lite_lang", currentLang); } catch (_e) {}
    if (lastGraphData) renderKnowledgeGraph(lastGraphData);
  }
  let visibleItems = [];
  const selectedItems = new Map();
  const selectedDocTypes = new Set();
  const ALL_DOC_TYPES = ["paper", "patent", "report", "decision", "knowledge", "history", "log"];

  function stripCtrl(s) {
    return String(s || "").replace(/[\\x00-\\x1f\\x7f\\u2028\\u2029\\u202a-\\u202e\\u2066-\\u2069]/g, "").trim();
  }

  function shQuote(s) {
    const clean = stripCtrl(s);
    return "'" + clean.replace(/'/g, "'\\\\''") + "'";
  }

  function isNamedProject(p) {
    return Boolean(p && p !== "pinned" && p !== "custom" && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(p));
  }

  function cleanSlug(raw, fallback) {
    const c = stripCtrl(raw).toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^[._-]+|[._-]+$/g, "").slice(0, 48);
    return /^[a-z0-9][a-z0-9._-]{0,47}$/.test(c) ? c : fallback;
  }

  function copyTextToClipboard(text, btn) {
    const orig = btn.textContent;
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(() => {
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = orig; }, 1400);
      }).catch(() => {
        btn.textContent = "Select & Copy";
        setTimeout(() => { btn.textContent = orig; }, 1600);
      });
    } else {
      btn.textContent = "Select & Copy";
      setTimeout(() => { btn.textContent = orig; }, 1600);
    }
  }

  function updateSelectionUI() {
    const count = selectedItems.size;
    el("selCountText").textContent = "Selected for Pack: " + count + " item" + (count === 1 ? "" : "s");
    updatePackExportCommands();
  }

  function updatePackExportCommands() {
    const pname = cleanSlug(el("pkName").value, "shared-knowledge");
    const outDir = stripCtrl(el("pkOut").value) || ("./" + pname + "-pack");
    const fmt = el("pkFmt").value === "json_bundle" ? "json_bundle" : "sqlite";
    const title = stripCtrl(el("pkTitle").value);
    const incTagsRaw = stripCtrl(el("pkIncTags").value);
    const incWs = Boolean(el("pkIncWs").checked);
    const exSup = Boolean(el("pkExSup").checked);
    const exExt = Boolean(el("pkExExt").checked);

    let hasSelectedExp = false;
    const validIds = [];
    selectedItems.forEach((info, id) => {
      if (/^[A-Za-z0-9_.:-]{1,128}$/.test(id)) {
        validIds.push(id);
        if (info.memory_kind === "experience") hasSelectedExp = true;
      }
    });
    const incExp = Boolean(el("pkIncExp").checked) || hasSelectedExp;

    const parts = ["mories-lite", "pack", "create"];
    const pinnedDbMode = Boolean(currentProject && !isNamedProject(currentProject));
    if (isNamedProject(currentProject)) parts.push("--project=" + shQuote(currentProject));
    parts.push("--name=" + shQuote(pname));
    parts.push("--out=" + shQuote(outDir));
    if (fmt !== "sqlite") parts.push("--format=" + shQuote(fmt));
    if (title) parts.push("--title=" + shQuote(title));
    if (selectedDocTypes.size > 0) {
      parts.push("--doc-types=" + shQuote(Array.from(selectedDocTypes).sort().join(",")));
    }
    if (incTagsRaw) {
      const cleanTags = incTagsRaw.split(",").map((t) => stripCtrl(t).replace(/^#+/, "")).filter(Boolean).slice(0, 16);
      if (cleanTags.length) parts.push("--include-tags=" + shQuote(cleanTags.join(",")));
    }
    if (validIds.length > 0) {
      parts.push("--include-ids=" + shQuote(validIds.join(",")));
    }
    if (incExp) parts.push("--include-experience");
    if (incWs) parts.push("--include-working-states");
    if (exSup) parts.push("--exclude-superseded");
    if (exExt) parts.push("--exclude-external-packs");
    if (el("pkReadOnly") && el("pkReadOnly").checked) parts.push("--read-only");
    const doEnc = Boolean(el("pkEncrypt") && el("pkEncrypt").checked);
    const keyOut = (outDir === "." || outDir === "./") ? ("../" + pname + ".key") : ("./" + pname + ".key");
    if (doEnc) {
      parts.push("--encrypt");
      parts.push("--key-file=" + shQuote(keyOut));
    }

    const cmdLines = doEnc
      ? ["mories-lite pack keygen --out=" + shQuote(keyOut), parts.join(" ")]
      : [parts.join(" ")];
    const cmd = cmdLines.join("\\n");
    el("pkExportCmd").textContent = cmd;

    const scopeNote = validIds.length > 0
      ? ("Cherry-picked " + validIds.length + " selected item(s) (--include-ids). Private items & secrets are always scrubbed.")
      : ("Exporting all matching active shared_local canonical items (personal DB, private items, working_state, and experience logs excluded by default).");
    el("pkSelInfo").textContent = scopeNote;
    const warns = [];
    if (hasSelectedExp && !el("pkIncExp").checked) {
      warns.push("Note: Selected items include an experience log, so --include-experience was automatically added.");
    }
    if (pinnedDbMode) {
      warns.push("Note: Dashboard is viewing a pinned/custom DB path; append --db-path='<your-db-path>' when running the command.");
    }
    if (doEnc) {
      warns.push("Security: Keep '" + keyOut + "' OUTSIDE '" + outDir + "' and share it via a separate secure channel (never paste keys into agent chat). manifest.json metadata remains plaintext.");
    }
    el("pkExportWarn").textContent = warns.join(" ");

    const promptLines = [
      "Create a shareable Mories Lite Knowledge Pack using the exact command below (do not include private items or personal.db):",
    ].concat(cmdLines.map((l) => "    " + l)).concat([
      "After running it, report the generated manifest.json path, artifact SHA-256, and exported item/relation counts."
    ]);
    el("pkExportPrompt").textContent = promptLines.join("\\n");
  }

  const RESERVED_PROJECT_SLUGS = new Set([
    "personal", "catalog", "archive", "hooks", "bindings",
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "lpt1", "lpt2", "lpt3"
  ]);

  function isValidNewProjectSlug(s) {
    return Boolean(s && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(s) && !RESERVED_PROJECT_SLUGS.has(s));
  }

  function updatePackImportCommands() {
    const src = stripCtrl(el("pkImpSrc").value);
    const pname = stripCtrl(el("pkImpName").value);
    const asProjRaw = stripCtrl(el("pkImpAsProj").value).toLowerCase();
    const asProj = isValidNewProjectSlug(asProjRaw) ? asProjRaw : "";
    const sha = stripCtrl(el("pkImpSha").value).toLowerCase();
    const doDry = Boolean(el("pkImpDry").checked);
    const noWs = Boolean(el("pkImpNoWs").checked);
    const pinnedDbMode = Boolean(currentProject && !isNamedProject(currentProject));

    const warns = [];
    if (src && src.includes("://") && !src.toLowerCase().startsWith("https://")) {
      warns.push("Remote URLs must use https:// (plaintext http:// and file:// are rejected fail-closed).");
    }
    if (asProjRaw && !asProj) {
      warns.push("--as-project slug must match ^[a-z0-9][a-z0-9_-]{0,63}$ (no dots, not reserved/personal).");
    }
    if (sha && !/^[0-9a-f]{64}$/.test(sha)) {
      warns.push("SHA-256 pin must be exactly 64 lowercase hex characters.");
    }
    if (pinnedDbMode && !asProj) {
      warns.push("Dashboard is viewing a pinned/custom DB path; append --db-path='<your-db-path>' before `--`.");
    }
    el("pkImportWarn").textContent = warns.join(" ");

    const effectiveSrc = src || "https://github.com/your-org/company-rd-pack";
    const verifyOpts = ["mories-lite", "pack", "verify"];
    const installOpts = ["mories-lite", "pack", "install"];
    if (asProj && asProj !== "personal") {
      installOpts.push("--as-project=" + shQuote(asProj));
    } else if (isNamedProject(currentProject)) {
      installOpts.push("--project=" + shQuote(currentProject));
    }
    if (pname) installOpts.push("--pack-name=" + shQuote(cleanSlug(pname, "external-pack")));
    if (sha && /^[0-9a-f]{64}$/.test(sha)) {
      verifyOpts.push("--sha256=" + shQuote(sha));
      installOpts.push("--sha256=" + shQuote(sha));
    }
    if (noWs) installOpts.push("--no-working-states");

    const verifyCmd = verifyOpts.concat(["--", shQuote(effectiveSrc)]).join(" ");
    const dryCmd = installOpts.concat(["--dry-run", "--", shQuote(effectiveSrc)]).join(" ");
    const liveCmd = installOpts.concat(["--", shQuote(effectiveSrc)]).join(" ");

    const lines = [];
    if (doDry) {
      lines.push(verifyCmd);
      lines.push(dryCmd);
    }
    lines.push(liveCmd);
    el("pkImportCmd").textContent = lines.join("\\n");

    const targetLabel = (asProj && asProj !== "personal")
      ? ("isolated new project DB '" + asProj + "'")
      : (isNamedProject(currentProject) ? currentProject : (pinnedDbMode ? "your pinned DB" : "personal"));
    const promptLines = [
      "Import the Mories Lite Knowledge Pack from " + shQuote(effectiveSrc) + " into " + targetLabel + ":",
      "1. Verify & dry-run first:",
      "    " + verifyCmd,
      "    " + dryCmd,
      "2. Show me the verified manifest (author, version, SHA-256, planned items) and confirm before running:",
      "    " + liveCmd,
      "3. Report any 0-LLM conflicts detected against my existing local decisions without overwriting them."
    ];
    el("pkImportPrompt").textContent = promptLines.join("\\n");
  }

  function updateMigrateCommands() {
    const src = stripCtrl(el("migSrc").value);
    const prof = el("migProfile").value || "obsidian";
    const kind = el("migKind").value || "fact";
    const wikiOut = stripCtrl(el("migWikiOut").value);
    const graphOut = stripCtrl(el("migGraphOut").value);
    const graphFmt = el("migGraphFmt").value || "cypher";
    const doDry = Boolean(el("migDry").checked);
    const autoRel = Boolean(el("migAutoRel").checked);
    const autoConf = Boolean(el("migAutoConflict").checked);
    const pinnedDbMode = Boolean(currentProject && !isNamedProject(currentProject));

    const warns = [];
    if (src && src.includes("..")) {
      warns.push("Path traversal ('..') is rejected fail-closed by Mories Lite; use a clean absolute or relative path.");
    }
    if (pinnedDbMode) {
      warns.push("Dashboard is viewing a pinned/custom DB path; insert --db-path='<your-db-path>' right after 'mories-lite'.");
    }
    el("migWarn").textContent = warns.join(" ");

    const effectiveSrc = src || (prof === "neo4j-graph" ? "./neo4j_apoc.jsonl" : (prof === "claude-md" ? "./CLAUDE.md" : "./my-obsidian-vault"));
    let baseParts;
    if (prof === "neo4j-graph") {
      baseParts = ["mories-lite", "import-graph", "--in=" + shQuote(effectiveSrc)];
      if (isNamedProject(currentProject)) baseParts.push("--project=" + shQuote(currentProject));
      if (kind !== "fact") baseParts.push("--default-kind=" + shQuote(kind));
      if (autoRel) baseParts.push("--auto-link-related");
      if (autoConf) baseParts.push("--auto-link");
    } else {
      baseParts = ["mories-lite", "pipeline", "--from-wiki=" + shQuote(effectiveSrc), "--profile=" + shQuote(prof)];
      if (isNamedProject(currentProject)) baseParts.push("--project=" + shQuote(currentProject));
      if (kind !== "fact") baseParts.push("--default-kind=" + shQuote(kind));
      if (!autoRel) baseParts.push("--no-auto-link-related");
      if (autoConf) baseParts.push("--auto-link");
      if (wikiOut) baseParts.push("--wiki-out=" + shQuote(wikiOut));
      if (graphOut) {
        baseParts.push("--graph-out=" + shQuote(graphOut));
        if (graphFmt !== "cypher") baseParts.push("--graph-format=" + shQuote(graphFmt));
      }
    }

    const dryCmd = baseParts.concat(["--dry-run"]).join(" ");
    const liveCmd = baseParts.join(" ");
    el("migCmd").textContent = doDry ? (dryCmd + "\\n" + liveCmd) : liveCmd;

    const targetLabel = isNamedProject(currentProject) ? currentProject : (pinnedDbMode ? "your pinned DB" : "personal");
    const promptLines = [
      "Migrate local knowledge from " + shQuote(effectiveSrc) + " (profile: " + prof + ") into Mories Lite project " + targetLabel + " (0-LLM):",
      "1. Run dry-run preview first:",
      "    " + dryCmd,
      "2. Show me the scanned file/item/tag/relation counts, then run the live migration:",
      "    " + liveCmd,
      "3. Report the imported item count, RELATED_TO graph edges created, and any 0-LLM conflicts detected."
    ];
    el("migPrompt").textContent = promptLines.join("\\n");
  }

  function updateSyncCommands() {
    const sid = cleanSlug(el("syncId").value, "team-wiki");
    const uri = stripCtrl(el("syncUri").value) || "github://org/llm-wiki@main/docs";
    const prof = el("syncProfile").value || "obsidian";
    const iv = Math.max(5, parseInt(el("syncInterval").value || "300", 10) || 300);
    const authRef = stripCtrl(el("syncAuthRef").value);
    const ep = stripCtrl(el("syncEndpoint").value);
    const addWatch = Boolean(el("syncWatchChk").checked);
    const allowPriv = Boolean(el("syncPrivateChk").checked);

    const warns = [];
    if (authRef && /^(ghp_|github_pat_|AKIA|ASIA|pypi-)/.test(authRef)) {
      warns.push("Never paste a raw secret token here — pass an ENV VAR name (e.g. GITHUB_TOKEN) or a 0600 file path!");
    }
    el("syncWarn").textContent = warns.join(" ");

    const addParts = ["mories-lite", "source", "add", shQuote(sid), shQuote(uri), "--profile=" + shQuote(prof), "--interval=" + String(iv)];
    if (isNamedProject(currentProject)) addParts.push("--project=" + shQuote(currentProject));
    if (ep) addParts.push("--endpoint=" + shQuote(ep));
    if (allowPriv) addParts.push("--allow-private-endpoint");
    if (authRef) {
      const isS3 = uri.toLowerCase().startsWith("s3://");
      const isEnv = /^[A-Z][A-Z0-9_]{1,63}$/.test(authRef);
      if (isS3) {
        addParts.push((isEnv ? "--env-prefix=" : "--creds-file=") + shQuote(authRef));
      } else {
        addParts.push((isEnv ? "--auth-env=" : "--token-file=") + shQuote(authRef));
      }
    }
    const lines = [
      addParts.join(" "),
      "mories-lite sync " + shQuote(sid) + " --dry-run",
      "mories-lite sync " + shQuote(sid),
    ];
    if (addWatch) lines.push("mories-lite watch start --interval=" + String(Math.min(iv, 60)));
    el("syncCmd").textContent = lines.join("\\n");
  }

  function handlePickedFolderFiles(fileList) {
    if (!fileList || !fileList.length) return;
    const MAX_PREVIEW_FILES = 5000;
    const totalFiles = fileList.length;
    const scanLimit = Math.min(totalFiles, MAX_PREVIEW_FILES);
    let folderName = "";
    let firstGraphRel = "";
    let mdCount = 0;
    let txtCount = 0;
    let graphCount = 0;
    let hasObsidian = false;
    let hasLlmWiki = false;
    let hasRdHints = false;
    let hasClaudeMd = false;
    for (let i = 0; i < scanLimit; i++) {
      const f = fileList[i];
      if (!f) continue;
      const rel = stripCtrl(f.webkitRelativePath || f.name || "");
      if (!rel) continue;
      const segs = rel.split("/").filter(Boolean);
      if (segs.some((s) => s === "..")) continue;
      if (!folderName && segs.length >= 1 && segs[0] !== ".") folderName = segs[0];
      const low = rel.toLowerCase();
      if (low.includes("/.obsidian/") || segs.includes(".obsidian")) hasObsidian = true;
      if (low.endsWith("/index.md") || low.includes("/wiki/") || low.includes("/concepts/") || low.includes("/entities/")) hasLlmWiki = true;
      if (low.includes("/papers/") || low.includes("/patents/") || low.includes("/reports/")) hasRdHints = true;
      const base = (segs[segs.length - 1] || "").toLowerCase();
      if (base === "claude.md" || base === "agents.md") hasClaudeMd = true;
      if (base.endsWith(".md") || base.endsWith(".markdown")) mdCount += 1;
      else if (base.endsWith(".txt")) txtCount += 1;
      else if (base.endsWith(".jsonl") || base.endsWith(".graphml")) {
        graphCount += 1;
        if (!firstGraphRel) firstGraphRel = segs.join("/");
      }
    }
    let suggested = "obsidian";
    if (hasObsidian) suggested = "obsidian";
    else if (hasLlmWiki) suggested = "llm-wiki";
    else if (hasRdHints || (txtCount > 0 && mdCount === 0)) suggested = "rd";
    else if (mdCount === 0 && graphCount > 0) suggested = "neo4j-graph";
    else if (hasClaudeMd && mdCount <= 2) suggested = "claude-md";
    else if (txtCount > 0) suggested = "rd";

    el("migProfile").value = suggested;
    if (suggested === "neo4j-graph" && firstGraphRel) {
      el("migSrc").value = "./" + firstGraphRel;
    } else if (folderName && folderName !== "." && folderName !== "..") {
      el("migSrc").value = "./" + folderName;
    }
    const sampleNote = totalFiles > MAX_PREVIEW_FILES
      ? (" (sampled first " + MAX_PREVIEW_FILES + " of " + totalFiles + " files)")
      : "";
    el("migPickInfo").textContent =
      "Previewed local folder '" + (folderName || "selected") + "' (client-side only, 0 bytes uploaded" + sampleNote + "): " +
      mdCount + " Markdown, " + txtCount + " TXT, " + graphCount + " graph files · Suggested profile: " + suggested +
      ". (Browsers hide full OS parent paths — edit the path above if this folder is outside your current working directory.)";
    updateMigrateCommands();
  }

  function initDocTypeChips() {
    const box = el("pkDocTypeChips");
    clear(box);
    ALL_DOC_TYPES.forEach((dt) => {
      const c = mk("span", "chip", dt);
      c.addEventListener("click", () => {
        if (selectedDocTypes.has(dt)) {
          selectedDocTypes.delete(dt);
          c.classList.remove("active-filter");
        } else {
          selectedDocTypes.add(dt);
          c.classList.add("active-filter");
        }
        updatePackExportCommands();
      });
      box.appendChild(c);
    });
  }

  function activeProjParam() {
    return currentProject ? "&project=" + encodeURIComponent(currentProject) : "";
  }

  function uiPrefsParam() {
    return "&lang=" + encodeURIComponent(currentLang) + "&theme=" + encodeURIComponent(currentTheme);
  }

  function renderKnowledgeGraph(graphObj) {
    lastGraphData = graphObj || { nodes: [], edges: [] };
    const nodes = Array.isArray(lastGraphData.nodes) ? lastGraphData.nodes : [];
    const edges = Array.isArray(lastGraphData.edges) ? lastGraphData.edges : [];
    const metaEl = el("graphMeta");
    const legEl = el("graphLegend");
    const wrap = el("graphCanvasWrap");
    clear(legEl);
    clear(wrap);
    metaEl.textContent = nodes.length + " nodes · " + edges.length + " edges";

    const legendItems = [
      ["#0284c7", tr("lg_hit")],
      ["#7c3aed", tr("lg_nb")],
      ["#64748b", tr("lg_sup")],
      ["#38bdf8", tr("lg_rel")],
      ["#f59e0b", tr("lg_sup_e")],
      ["#ef4444", tr("lg_con_e")],
    ];
    legendItems.forEach(([color, label]) => {
      const sp = mk("span");
      const dot = mk("span", "lg-dot");
      dot.style.background = color;
      sp.appendChild(dot);
      sp.appendChild(document.createTextNode(label));
      legEl.appendChild(sp);
    });

    if (!nodes.length) {
      const empty = mk("div", "muted", tr("graph_no_nodes"));
      empty.style.padding = "18px";
      wrap.appendChild(empty);
      return;
    }

    const SVG_NS = "http://www.w3.org/2000/svg";
    const mkSvg = (tag, attrs) => {
      const n = document.createElementNS(SVG_NS, tag);
      if (attrs) {
        Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, String(v)));
      }
      return n;
    };
    const W = 900;
    const H = 340;
    const cx = W / 2;
    const cy = H / 2;
    const svg = mkSvg("svg", { class: "graph-svg", viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": "Knowledge Graph" });

    // Arrowhead markers
    const defs = mkSvg("defs");
    [["rel", "#38bdf8"], ["sup", "#f59e0b"], ["con", "#ef4444"]].forEach(([mid, col]) => {
      const m = mkSvg("marker", { id: "arrow-" + mid, viewBox: "0 0 10 10", refX: "18", refY: "5", markerWidth: "6", markerHeight: "6", orient: "auto-start-reverse" });
      m.appendChild(mkSvg("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: col }));
      defs.appendChild(m);
    });
    svg.appendChild(defs);

    const hits = nodes.filter((nd) => nd.role !== "neighbor");
    const nbs = nodes.filter((nd) => nd.role === "neighbor");
    const pos = new Map();
    const placeRing = (arr, rx, ry, phase) => {
      const len = arr.length;
      if (len === 1 && rx < 200) {
        pos.set(arr[0].id, { x: cx, y: cy });
        return;
      }
      arr.forEach((nd, i) => {
        const ang = phase + (2 * Math.PI * i) / Math.max(1, len);
        pos.set(nd.id, { x: cx + rx * Math.cos(ang), y: cy + ry * Math.sin(ang) });
      });
    };
    placeRing(hits, nbs.length ? 150 : 250, nbs.length ? 85 : 115, -Math.PI / 2);
    placeRing(nbs, 355, 130, -Math.PI / 2 + 0.35);

    const isLight = currentTheme === "light";
    const textCol = isLight ? "#0f172a" : "#e2e8f0";

    // Edges first
    edges.forEach((ed) => {
      const a = pos.get(ed.source);
      const b = pos.get(ed.target);
      if (!a || !b) return;
      const rt = String(ed.rel_type || "RELATED_TO");
      const col = rt === "SUPERSEDES" ? "#f59e0b" : (rt === "CONTRADICTS" ? "#ef4444" : "#38bdf8");
      const mkey = rt === "SUPERSEDES" ? "sup" : (rt === "CONTRADICTS" ? "con" : "rel");
      const lineAttrs = { x1: a.x.toFixed(1), y1: a.y.toFixed(1), x2: b.x.toFixed(1), y2: b.y.toFixed(1), stroke: col, "stroke-width": "2", opacity: "0.85", "marker-end": "url(#arrow-" + mkey + ")" };
      if (rt === "CONTRADICTS") lineAttrs["stroke-dasharray"] = "5 4";
      const line = mkSvg("line", lineAttrs);
      const tip = mkSvg("title");
      tip.textContent = rt + (ed.reason ? " (" + ed.reason + ")" : "");
      line.appendChild(tip);
      svg.appendChild(line);

      const mx = (a.x + b.x) / 2;
      const my = (a.y + b.y) / 2 - 4;
      const lbl = mkSvg("text", { x: mx.toFixed(1), y: my.toFixed(1), "text-anchor": "middle", fill: col, "font-size": "9.5", "font-weight": "600" });
      lbl.textContent = rt;
      svg.appendChild(lbl);
    });

    // Clickable Nodes
    nodes.forEach((nd) => {
      const p = pos.get(nd.id);
      if (!p) return;
      const g = mkSvg("g", { style: "cursor:pointer;" });
      const href = "/item/" + encodeURIComponent(nd.id) + "?namespace=" + encodeURIComponent(currentNamespace) + activeProjParam() + uiPrefsParam();
      g.addEventListener("click", () => { window.open(href, "_blank", "noopener,noreferrer"); });
      const fill = nd.superseded ? "#64748b" : (nd.role === "neighbor" ? "#7c3aed" : "#0284c7");
      const stroke = nd.contradicted ? "#ef4444" : (isLight ? "#ffffff" : "#0f172a");
      const cAttrs = { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: nd.role === "neighbor" ? "11" : "14", fill: fill, stroke: stroke, "stroke-width": nd.contradicted ? "3" : "2" };
      if (nd.superseded) cAttrs["stroke-dasharray"] = "3 2";
      g.appendChild(mkSvg("circle", cAttrs));

      const t = mkSvg("title");
      t.textContent = "[" + nd.kind + "/" + nd.doc_type + "] " + nd.label + " (" + nd.id + ")";
      g.appendChild(t);

      const shortLbl = String(nd.label || nd.id).slice(0, 22);
      const txt = mkSvg("text", { x: p.x.toFixed(1), y: (p.y + 26).toFixed(1), "text-anchor": "middle", fill: textCol, "font-size": "10.5", "font-weight": "600" });
      txt.textContent = shortLbl;
      g.appendChild(txt);
      svg.appendChild(g);
    });

    wrap.appendChild(svg);
    if (!edges.length) {
      const note = mk("div", "muted", tr("graph_empty"));
      note.style.padding = "8px 12px";
      note.style.borderTop = "1px solid var(--border)";
      wrap.appendChild(note);
    }
  }

  function renderItemCard(it, isRelated) {
    const iid = String(it.item_id || "");
    const isSelected = Boolean(iid && selectedItems.has(iid));
    const box = mk("div", isSelected ? "item selected" : "item");
    const head = mk("div", "item-head");
    const headLeft = mk("div", "item-head-left");
    if (iid) {
      const selLbl = mk("label", "item-sel");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = isSelected;
      cb.addEventListener("change", () => {
        if (cb.checked) {
          selectedItems.set(iid, {
            item_id: iid,
            memory_kind: it.memory_kind || "fact",
            doc_type: (it.metadata && it.metadata.doc_type) || it.doc_type || "",
          });
          box.classList.add("selected");
        } else {
          selectedItems.delete(iid);
          box.classList.remove("selected");
        }
        updateSelectionUI();
      });
      selLbl.appendChild(cb);
      selLbl.appendChild(mk("span", "", "Pack"));
      headLeft.appendChild(selLbl);
    }
    const left = mk("span");
    const meta = (it.metadata && typeof it.metadata === "object") ? it.metadata : {};
    const dt = meta.doc_type || it.doc_type || "";
    const badges = [it.memory_kind || "fact"];
    if (dt) badges.push(dt);
    if (meta.source_pack || it.source_pack) badges.push("pack:" + (meta.source_pack || it.source_pack));
    if (isRelated && it.relation_type) badges.push(it.relation_type + " (hop " + (it.relation_hop || 1) + ")");
    if (it.score !== undefined) badges.push("score " + Number(it.score).toFixed(3));
    left.textContent = badges.join(" · ");
    headLeft.appendChild(left);
    const right = mk("span");
    const tsText = (it.valid_time || "").slice(0, 19);
    if (tsText) right.appendChild(document.createTextNode(tsText + " · "));
    if (iid) {
      const idLink = mk("a", "inline-link", iid.slice(0, 12));
      idLink.href = "/item/" + encodeURIComponent(iid) + "?namespace=" + encodeURIComponent(currentNamespace) + activeProjParam() + uiPrefsParam();
      idLink.target = "_blank";
      idLink.rel = "noopener noreferrer";
      idLink.title = "Open full stored DB record";
      right.appendChild(idLink);
    }
    head.appendChild(headLeft);
    head.appendChild(right);
    box.appendChild(head);

    box.appendChild(mk("div", "item-content", it.content || it.preview || ""));

    const sf = meta.source_file || it.source_file;
    const hasIds = Array.isArray(meta.identifiers) && meta.identifiers.length > 0;
    const hasReason = Boolean(isRelated && it.relation_reason);
    if (sf || hasIds || hasReason) {
      const provDiv = mk("div", "prov");
      let needSep = false;
      if (sf) {
        let loc = sf;
        if (meta.line_start || it.line_start) {
          loc += ":" + (meta.line_start || it.line_start) + "-" + (meta.line_end || it.line_end || meta.line_start || it.line_start);
        }
        if (meta.page || it.page) loc += " (p." + (meta.page || it.page) + ")";
        provDiv.appendChild(document.createTextNode("Source: "));
        const srcLink = mk("a", "inline-link", loc);
        let srcHref = "/source?file=" + encodeURIComponent(sf) + "&namespace=" + encodeURIComponent(currentNamespace) + activeProjParam() + uiPrefsParam();
        if (iid) {
          srcHref += "&highlight=" + encodeURIComponent(iid) + "#chunk-" + encodeURIComponent(iid.replace(/[^A-Za-z0-9_.:-]/g, "_"));
        }
        srcLink.href = srcHref;
        srcLink.target = "_blank";
        srcLink.rel = "noopener noreferrer";
        srcLink.title = "Open reassembled source document from SQLite DB";
        provDiv.appendChild(srcLink);
        needSep = true;
      }
      if (hasIds) {
        if (needSep) provDiv.appendChild(document.createTextNode(" | "));
        provDiv.appendChild(document.createTextNode("IDs: " + meta.identifiers.join(", ")));
        needSep = true;
      }
      if (hasReason) {
        if (needSep) provDiv.appendChild(document.createTextNode(" | "));
        provDiv.appendChild(document.createTextNode("Link reason: " + it.relation_reason));
      }
      box.appendChild(provDiv);
    }

    const extraLines = [];
    if (Array.isArray(meta.measurements) && meta.measurements.length) {
      extraLines.push("Measurements: " + meta.measurements.join(", "));
    }
    if (Array.isArray(meta.formulas) && meta.formulas.length) {
      extraLines.push("Formulas: " + meta.formulas.join(" ; "));
    }
    if (Array.isArray(meta.tables) && meta.tables.length) {
      meta.tables.forEach((t) => {
        if (!t || typeof t !== "object") return;
        const hdr = Array.isArray(t.headers) ? t.headers.join(" | ") : "";
        extraLines.push("Table (" + (t.row_count || 0) + " rows): " + (t.caption ? t.caption + " — " : "") + hdr);
      });
    }
    if (Array.isArray(meta.figures) && meta.figures.length) {
      meta.figures.forEach((f) => {
        if (!f || typeof f !== "object") return;
        extraLines.push("Figure: " + (f.caption ? f.caption + " -> " : "") + (f.path || ""));
      });
    }
    if (extraLines.length) {
      box.appendChild(mk("div", "meta-box", extraLines.join("\\n")));
    }

    const tags = Array.isArray(meta.tags) ? meta.tags : (Array.isArray(it.tags) ? it.tags : []);
    if (tags.length) {
      const chips = mk("div", "chips");
      tags.slice(0, 12).forEach((t) => {
        const c = mk("span", String(t).startsWith("pack:") ? "chip pack" : "chip", "#" + t);
        c.addEventListener("click", () => { el("tagInput").value = t; runSearch(); });
        chips.appendChild(c);
      });
      box.appendChild(chips);
    }
    return box;
  }

  async function loadOverview() {
    const res = await fetch("/api/overview?namespace=" + encodeURIComponent(currentNamespace) + activeProjParam());
    const data = await res.json();
    if (!data.ok) {
      el("searchStatus").textContent = "Error: " + (data.detail || data.error || "failed");
      return;
    }
    const sel = el("projectSel");
    if (Array.isArray(data.projects)) {
      const targetProj = currentProject || data.active_project || "";
      clear(sel);
      data.projects.forEach((p) => {
        const roTag = p.read_only ? " [RO]" : "";
        const suffix = (p.is_mcp_active ? " (active)" : (p.is_default ? " (default)" : "")) + roTag;
        const opt = mk("option", "", p.slug + suffix);
        opt.value = p.slug;
        if (p.slug === targetProj || (!targetProj && p.slug === data.active_project)) opt.selected = true;
        sel.appendChild(opt);
      });
      currentProject = sel.value || data.active_project || "";
    }
    const roBadge = el("roBadge");
    if (roBadge) {
      if (data.read_only) {
        roBadge.style.display = "inline-block";
        roBadge.textContent = currentLang === "ko" ? "읽기 전용 DB [RO]" : "READ-ONLY DB [RO]";
      } else {
        roBadge.style.display = "none";
      }
    }

    const kpi = el("kpiGrid");
    clear(kpi);
    const relTotal = Object.values(data.by_rel_type || {}).reduce((a, b) => a + b, 0);
    const cards = [
      [tr("kpi_active"), data.current_active, "ok"],
      [tr("kpi_sup"), data.superseded_count, ""],
      [tr("kpi_rels"), relTotal, ""],
      [tr("kpi_packs"), (data.source_packs || []).length, ""],
      [tr("kpi_conflicts"), data.audit_deferred ? "Run Audit" : data.conflicts_found, data.conflicts_found > 0 ? "warn" : "ok"],
      [tr("kpi_epoch"), data.epoch, ""],
    ];
    cards.forEach(([label, val, cls]) => {
      const c = mk("div", "card");
      c.appendChild(mk("div", "kpi-label", label));
      c.appendChild(mk("div", "kpi-val " + cls, val));
      kpi.appendChild(c);
    });

    const dist = el("distBox");
    clear(dist);
    const kindLine = Object.entries(data.by_memory_kind || {}).map(([k, v]) => k + ":" + v).join(" · ") || "none";
    const dtLine = Object.entries(data.by_doc_type || {}).map(([k, v]) => k + ":" + v).join(" · ") || "none";
    const relLine = Object.entries(data.by_rel_type || {}).map(([k, v]) => k + ":" + v).join(" · ") || "none";
    dist.appendChild(mk("div", "", "Kinds: " + kindLine));
    dist.appendChild(mk("div", "", "Doc Types: " + dtLine));
    dist.appendChild(mk("div", "", "Relations: " + relLine));

    const pbox = el("packsBox");
    clear(pbox);
    if (!(data.source_packs || []).length) {
      pbox.appendChild(mk("span", "muted", tr("no_packs")));
    } else {
      data.source_packs.forEach((p) => {
        const c = mk("span", "chip pack", "pack:" + p.pack + " (" + p.count + ")");
        c.addEventListener("click", () => { el("tagInput").value = "pack:" + p.pack; runSearch(); });
        pbox.appendChild(c);
      });
    }

    const tbox = el("tagsBox");
    clear(tbox);
    (data.top_tags || []).forEach((t) => {
      const c = mk("span", String(t.tag).startsWith("pack:") ? "chip pack" : "chip", "#" + t.tag + " (" + t.count + ")");
      c.addEventListener("click", () => { el("tagInput").value = t.tag; runSearch(); });
      tbox.appendChild(c);
    });

    const sbox = el("syncSourcesBox");
    if (sbox) {
      clear(sbox);
      const wsInfo = data.watch_status || {};
      const wBadge = mk("div", "sub", (currentLang === "ko" ? "워처 상태: " : "Watcher: ") + (wsInfo.running ? "RUNNING" : "STOPPED"));
      sbox.appendChild(wBadge);
      const srcs = data.synced_sources || [];
      if (!srcs.length) {
        sbox.appendChild(mk("div", "muted", tr("no_synced_sources")));
      } else {
        srcs.forEach((s) => {
          const d = mk("div", "item");
          d.appendChild(mk("div", "rel-tag", "[" + String(s.kind || "local").toUpperCase() + "] " + s.source_id + " (" + (s.files_tracked || 0) + " files)"));
          d.appendChild(mk("div", "muted", (s.uri || "") + " · " + (s.last_status || "never") + (s.last_sync_at ? (" · " + String(s.last_sync_at).slice(0, 19)) : "")));
          sbox.appendChild(d);
        });
      }
    }

    const cbox = el("conflictsBox");
    clear(cbox);
    if (data.audit_deferred) {
      cbox.textContent = "Large store (>1,000 items): call /api/audit or `mories-lite audit` on demand.";
    } else if (!data.conflicts_found) {
      cbox.textContent = tr("no_conflicts");
    } else {
      (data.conflicts || []).forEach((cf) => {
        if (!cf || typeof cf !== "object") return;
        const d = mk("div", "item");
        d.appendChild(mk("div", "rel-tag", "CONFLICT (" + (cf.structural_conflict || cf.reason || "spec_mismatch") + ")"));
        const lhs = cf.older_preview || cf.older_item_id || "";
        const rhs = cf.newer_preview || cf.newer_item_id || "";
        d.appendChild(mk("div", "muted", lhs + "  VS  " + rhs));
        cbox.appendChild(d);
      });
    }

    const wbox = el("wsBox");
    clear(wbox);
    if (!(data.working_states || []).length) {
      wbox.textContent = tr("no_ws");
    } else {
      data.working_states.forEach((w) => {
        const d = mk("div", "item");
        d.appendChild(mk("div", "rel-tag", w.topic));
        d.appendChild(mk("div", "muted", w.summary_markdown || ""));
        wbox.appendChild(d);
      });
    }

    if (!el("qInput").value.trim()) {
      visibleItems = Array.isArray(data.recent_items) ? data.recent_items : [];
      el("resultsTitle").textContent = tr("recent_heading") + " (" + visibleItems.length + ")";
      const rlist = el("resultsList");
      clear(rlist);
      visibleItems.forEach((it) => rlist.appendChild(renderItemCard(it, false)));
      el("relatedSection").style.display = "none";
      renderKnowledgeGraph(data.graph || { nodes: [], edges: [] });
    }
    updatePackExportCommands();
    updatePackImportCommands();
    updateMigrateCommands();
  }

  async function runSearch() {
    const q = el("qInput").value.trim();
    if (!q) {
      await loadOverview();
      el("searchStatus").textContent = "";
      return;
    }
    const params = new URLSearchParams({
      q: q,
      namespace: currentNamespace,
      c3_mode: el("c3Sel").value,
      expand_hops: el("hopSel").value,
      limit: "12",
    });
    if (currentProject) params.set("project", currentProject);
    if (el("docTypeSel").value) params.set("doc_type", el("docTypeSel").value);
    if (el("kindSel").value) params.set("memory_kind", el("kindSel").value);
    if (el("tagInput").value.trim()) params.set("tag", el("tagInput").value.trim());

    const t0 = performance.now();
    const res = await fetch("/api/search?" + params.toString());
    const data = await res.json();
    const ms = (performance.now() - t0).toFixed(1);
    if (!data.ok) {
      el("searchStatus").textContent = "Search rejected: " + (data.detail || data.error || "error");
      return;
    }
    const items = data.items || [];
    const rels = data.related_items || [];
    visibleItems = items.concat(rels);
    renderKnowledgeGraph(data.graph || { nodes: [], edges: [] });
    const gEdges = (data.graph && Number(data.graph.edge_count)) || 0;
    el("searchStatus").textContent =
      "Found " + items.length + " items + " + rels.length + " related graph neighbors (" + gEdges + " graph edges) in " + ms + " ms.";
    el("resultsTitle").textContent = (currentLang === "ko" ? "검색 결과" : "Search Results") + " (" + items.length + ")";
    const rlist = el("resultsList");
    clear(rlist);
    if (!items.length) {
      rlist.appendChild(mk("div", "muted", tr("no_matches")));
    } else {
      items.forEach((it) => rlist.appendChild(renderItemCard(it, false)));
    }
    const rsec = el("relatedSection");
    const rbox = el("relatedList");
    clear(rbox);
    if (rels.length) {
      rsec.style.display = "block";
      rels.forEach((it) => rbox.appendChild(renderItemCard(it, true)));
    } else {
      rsec.style.display = "none";
    }
  }

  el("searchBtn").addEventListener("click", () => runSearch());
  el("qInput").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); runSearch(); } });
  el("projectSel").addEventListener("change", () => {
    currentProject = el("projectSel").value;
    selectedItems.clear();
    updateSelectionUI();
    updatePackImportCommands();
    updateMigrateCommands();
    updateSyncCommands();
    if (el("qInput").value.trim()) { loadOverview().then(runSearch); } else { loadOverview(); }
  });
  el("refreshBtn").addEventListener("click", () => { loadOverview(); if (el("qInput").value.trim()) runSearch(); });
  el("clearTagBtn").addEventListener("click", () => { el("tagInput").value = ""; if (el("qInput").value.trim()) runSearch(); });

  el("selVisibleBtn").addEventListener("click", () => {
    visibleItems.forEach((it) => {
      const iid = String(it.item_id || "");
      if (iid) {
        selectedItems.set(iid, {
          item_id: iid,
          memory_kind: it.memory_kind || "fact",
          doc_type: (it.metadata && it.metadata.doc_type) || it.doc_type || "",
        });
      }
    });
    updateSelectionUI();
    if (el("qInput").value.trim()) { runSearch(); } else { loadOverview(); }
  });
  el("clearSelBtn").addEventListener("click", () => {
    selectedItems.clear();
    updateSelectionUI();
    if (el("qInput").value.trim()) { runSearch(); } else { loadOverview(); }
  });

  function activateComposerTab(which) {
    const map = [
      ["export", "tabExportBtn", "packExportPane"],
      ["import", "tabImportBtn", "packImportPane"],
      ["migrate", "tabMigrateBtn", "packMigratePane"],
      ["sync", "tabSyncBtn", "packSyncPane"],
    ];
    map.forEach(([key, btnId, paneId]) => {
      const on = key === which;
      el(btnId).classList.toggle("active", on);
      el(paneId).style.display = on ? "block" : "none";
    });
  }
  el("tabExportBtn").addEventListener("click", () => activateComposerTab("export"));
  el("tabImportBtn").addEventListener("click", () => activateComposerTab("import"));
  el("tabMigrateBtn").addEventListener("click", () => activateComposerTab("migrate"));
  el("tabSyncBtn").addEventListener("click", () => activateComposerTab("sync"));

  ["pkName", "pkOut", "pkFmt", "pkTitle", "pkIncTags", "pkIncExp", "pkIncWs", "pkExSup", "pkExExt", "pkReadOnly", "pkEncrypt"].forEach((id) => {
    el(id).addEventListener("input", updatePackExportCommands);
    el(id).addEventListener("change", updatePackExportCommands);
  });
  ["pkImpSrc", "pkImpName", "pkImpAsProj", "pkImpSha", "pkImpDry", "pkImpNoWs"].forEach((id) => {
    el(id).addEventListener("input", updatePackImportCommands);
    el(id).addEventListener("change", updatePackImportCommands);
  });
  el("langBtn").addEventListener("click", () => {
    currentLang = currentLang === "ko" ? "en" : "ko";
    applyI18n();
    loadOverview();
  });
  el("themeBtn").addEventListener("click", () => {
    currentTheme = currentTheme === "light" ? "dark" : "light";
    applyTheme();
  });
  el("copySwitchBtn").addEventListener("click", () => {
    const slug = isNamedProject(currentProject) ? currentProject : "personal";
    const prompt = currentLang === "ko"
      ? ("현재 Mories Lite 메인 기억 DB를 '" + slug + "'(으)로 온라인 전환해 주세요: mories_lite_index(action='switch_project', project='" + slug + "')")
      : ("Switch the active Mories Lite main memory DB online to '" + slug + "' via mories_lite_index(action='switch_project', project='" + slug + "').");
    copyTextToClipboard(prompt, el("copySwitchBtn"));
  });
  ["migSrc", "migProfile", "migKind", "migWikiOut", "migGraphOut", "migGraphFmt", "migDry", "migAutoRel", "migAutoConflict"].forEach((id) => {
    el(id).addEventListener("input", updateMigrateCommands);
    el(id).addEventListener("change", updateMigrateCommands);
  });
  ["syncId", "syncUri", "syncProfile", "syncInterval", "syncAuthRef", "syncEndpoint", "syncWatchChk", "syncPrivateChk"].forEach((id) => {
    el(id).addEventListener("input", updateSyncCommands);
    el(id).addEventListener("change", updateSyncCommands);
  });
  el("copySyncCmdBtn").addEventListener("click", () => copyTextToClipboard(el("syncCmd").textContent, el("copySyncCmdBtn")));
  el("migPickBtn").addEventListener("click", () => el("migDirPicker").click());
  el("migDirPicker").addEventListener("change", (e) => {
    handlePickedFolderFiles(e.target.files);
    e.target.value = "";
  });

  el("copyExportCmdBtn").addEventListener("click", () => copyTextToClipboard(el("pkExportCmd").textContent, el("copyExportCmdBtn")));
  el("copyExportPromptBtn").addEventListener("click", () => copyTextToClipboard(el("pkExportPrompt").textContent, el("copyExportPromptBtn")));
  el("copyImportCmdBtn").addEventListener("click", () => copyTextToClipboard(el("pkImportCmd").textContent, el("copyImportCmdBtn")));
  el("copyImportPromptBtn").addEventListener("click", () => copyTextToClipboard(el("pkImportPrompt").textContent, el("copyImportPromptBtn")));
  el("copyMigCmdBtn").addEventListener("click", () => copyTextToClipboard(el("migCmd").textContent, el("copyMigCmdBtn")));
  el("copyMigPromptBtn").addEventListener("click", () => copyTextToClipboard(el("migPrompt").textContent, el("copyMigPromptBtn")));

  initDocTypeChips();
  applyTheme();
  applyI18n();
  updatePackExportCommands();
  updatePackImportCommands();
  updateMigrateCommands();
  updateSyncCommands();
  loadOverview();
})();
"""


class MoriesLiteUIServer(ThreadingHTTPServer):
    """Loopback-only read-only HTTP server with pooled engines and clean shutdown."""

    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        home: Optional[Path],
        default_project: Optional[str],
        pinned_db_path: Optional[Path],
        viewer_agent_id: Optional[str],
        allow_plaintext_ui: bool,
        active_project_getter: Optional[Callable[[], Optional[str]]] = None,
        server_token: Optional[str] = None,
        idle_timeout_seconds: float = 0.0,
    ) -> None:
        self._ui_home = home
        self._ui_default_project = default_project
        self._ui_pinned_db_path = pinned_db_path
        self._ui_viewer = viewer_agent_id
        self._ui_allow_plaintext = bool(allow_plaintext_ui)
        self._ui_active_project_getter = active_project_getter
        self._ui_token = str(server_token or secrets.token_hex(16))
        self._ui_started_monotonic = time.monotonic()
        self._ui_last_activity = self._ui_started_monotonic
        self._ui_idle_timeout = max(0.0, float(idle_timeout_seconds or 0.0))
        self._ui_lock = threading.Lock()
        self._ui_engines: Dict[str, MoriesPersonalLiteEngine] = {}
        super().__init__(server_address, handler_cls)

    def _current_mcp_active_project(self) -> Optional[str]:
        getter = self._ui_active_project_getter
        if getter is None:
            return None
        try:
            val = getter()
        except Exception:
            return None
        clean = str(val or "").strip()
        return clean or None

    def touch_activity(self) -> None:
        self._ui_last_activity = time.monotonic()

    def _allowed_projects_catalog(self) -> List[Dict[str, Any]]:
        raw_allow = os.environ.get("MORIES_LITE_ALLOWED_PROJECTS", "").strip()
        allowed_set: Optional[set[str]] = None
        if raw_allow:
            allowed_set = {
                validate_project_slug(tok.strip(), allow_personal=True)
                for tok in raw_allow.split(",")
                if tok.strip()
            }
            if not allowed_set:
                raise PersonalLiteValidationError(
                    "MORIES_LITE_ALLOWED_PROJECTS is set but contains no valid project slugs"
                )
        if self._ui_pinned_db_path is not None:
            if allowed_set is not None:
                raise PersonalLiteValidationError(
                    "Pinned db_path cannot be combined with MORIES_LITE_ALLOWED_PROJECTS"
                )
            return [{"slug": self._ui_default_project or "pinned", "db_path": str(self._ui_pinned_db_path), "is_default": True}]
        out: List[Dict[str, Any]] = []
        default_slug = self._ui_default_project or "personal"
        if allowed_set is None or "personal" in allowed_set:
            pers_path, _, _ = resolve_db_path(project="personal", home=self._ui_home)
            if pers_path.is_file() and not pers_path.is_symlink():
                out.append({"slug": "personal", "db_path": str(pers_path), "is_default": default_slug == "personal"})
            else:
                legacy_pers = resolve_lite_home(self._ui_home) / "mories_lite.db"
                if legacy_pers.is_file() and not legacy_pers.is_symlink():
                    out.append({"slug": "personal", "db_path": str(legacy_pers), "is_default": default_slug == "personal"})
        proj_info = list_projects(home=self._ui_home)
        proj_list = proj_info.get("projects") if isinstance(proj_info, Mapping) else proj_info
        for p in (proj_list or ()):
            if not isinstance(p, Mapping):
                continue
            slug = str(p.get("project") or p.get("slug") or "")
            if slug and slug != "personal" and not slug.startswith("legacy:"):
                if allowed_set is not None and slug not in allowed_set:
                    continue
                out.append({
                    "slug": slug,
                    "db_path": str(p.get("db_path") or ""),
                    "is_default": slug == default_slug,
                    "read_only": bool(p.get("read_only")),
                })
        return out

    def get_store_for_project(self, requested_project: Optional[str]) -> Tuple[str, MoriesPersonalLiteEngine]:
        if self._ui_pinned_db_path is not None:
            slug = self._ui_default_project or "pinned"
            db_path = self._ui_pinned_db_path
        else:
            dyn_active = self._current_mcp_active_project() if not requested_project else None
            raw = (requested_project or dyn_active or self._ui_default_project or "personal").strip()
            slug = "personal" if raw == "personal" else validate_project_slug(raw)
            allowed = {p["slug"]: Path(p["db_path"]) for p in self._allowed_projects_catalog()}
            if slug not in allowed and dyn_active and self._ui_default_project in allowed:
                slug = str(self._ui_default_project)
            if slug not in allowed:
                raise PersonalLiteValidationError(f"Unknown or uninitialized project {slug!r}")
            db_path = allowed[slug]

        validated_path = _validate_db_path(db_path)
        if not validated_path.is_file():
            raise PersonalLiteValidationError(f"Project database not found for {slug!r}")
        key = str(validated_path.resolve())
        with self._ui_lock:
            eng = self._ui_engines.get(key)
            if eng is not None:
                return slug, eng
            is_crypto = _detect_db_crypto_fail_closed(validated_path)
            if is_crypto and not self._ui_allow_plaintext:
                raise PersonalLiteValidationError(
                    "Refusing to serve crypto_enabled=True DB over local HTTP UI without --allow-plaintext-ui"
                )
            eng = MoriesPersonalLiteEngine(db_path=validated_path, crypto_enabled=is_crypto, local_ml_mode="off")
            self._ui_engines[key] = eng
            return slug, eng

    def server_close(self) -> None:
        with self._ui_lock:
            for eng in list(self._ui_engines.values()):
                try:
                    eng.close()
                except Exception:
                    pass
            self._ui_engines.clear()
        super().server_close()


class _MoriesLiteUIServerIPv6(MoriesLiteUIServer):
    address_family = socket.AF_INET6


class _MoriesLiteUIHandler(BaseHTTPRequestHandler):
    server: MoriesLiteUIServer
    timeout = 10.0

    def log_message(self, format: str, *args: Any) -> None:  # pragma: no cover
        return

    def _send_security_headers(
        self,
        content_type: str,
        content_len: int,
        *,
        allow_header: Optional[str] = None,
        csp_header: Optional[str] = None,
    ) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(content_len))
        if allow_header:
            self.send_header("Allow", allow_header)
        self.send_header("Content-Security-Policy", csp_header or _CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        head_only: bool = False,
        allow_header: Optional[str] = None,
        csp_header: Optional[str] = None,
    ) -> None:
        self.send_response(status)
        self._send_security_headers(content_type, len(body), allow_header=allow_header, csp_header=csp_header)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: Mapping[str, Any],
        *,
        head_only: bool = False,
        allow_header: Optional[str] = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", body, head_only=head_only, allow_header=allow_header)

    def _check_host_guard(self) -> bool:
        if not _is_loopback_host_headers(self.headers.get_all("Host")):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "forbidden_host", "detail": "Single loopback Host header required"},
            )
            return False
        return True

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        """Override stdlib HTML error reflection with strict JSON + security headers (405 for unsupported verbs)."""
        if code == HTTPStatus.NOT_IMPLEMENTED:
            self._send_json(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"ok": False, "error": "method_not_allowed", "detail": "Mories Lite UI is strictly read-only (GET/HEAD only)"},
                allow_header="GET, HEAD",
            )
            return
        self._send_json(int(code), {"ok": False, "error": "http_error", "status": int(code)})

    def _method_not_allowed(self) -> None:
        if not self._check_host_guard():
            return
        self._send_json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"ok": False, "error": "method_not_allowed", "detail": "Mories Lite UI is strictly read-only (GET/HEAD only)"},
            allow_header="GET, HEAD",
        )

    def do_POST(self) -> None:
        self._method_not_allowed()

    def do_PUT(self) -> None:
        self._method_not_allowed()

    def do_DELETE(self) -> None:
        self._method_not_allowed()

    def do_PATCH(self) -> None:
        self._method_not_allowed()

    def do_OPTIONS(self) -> None:
        self._method_not_allowed()

    def do_TRACE(self) -> None:
        self._method_not_allowed()

    def do_HEAD(self) -> None:
        self._handle_get(head_only=True)

    def do_GET(self) -> None:
        self._handle_get(head_only=False)

    def _handle_get(self, *, head_only: bool) -> None:
        if not self._check_host_guard():
            return
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

        def _qp(name: str, default: str = "") -> str:
            vals = qs.get(name)
            return vals[0].strip() if vals else default

        try:
            if path == "/api/health":
                req_tok = str(self.headers.get("X-Mories-UI-Token") or "").strip()
                health_payload: Dict[str, Any] = {
                    "ok": True,
                    "pid": os.getpid(),
                    "active_project": self.server._current_mcp_active_project() or self.server._ui_default_project or "personal",
                    "uptime_sec": round(max(0.0, time.monotonic() - self.server._ui_started_monotonic), 2),
                }
                if req_tok:
                    health_payload["token_match"] = hmac.compare_digest(req_tok, self.server._ui_token)
                self._send_json(HTTPStatus.OK, health_payload, head_only=head_only)
                return
            self.server.touch_activity()
            if path in ("/", "/index.html"):
                self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", _DASHBOARD_HTML.encode("utf-8"), head_only=head_only)
                return
            if path == "/app.js":
                self._send_bytes(
                    HTTPStatus.OK,
                    "application/javascript; charset=utf-8",
                    _DASHBOARD_JS.encode("utf-8"),
                    head_only=head_only,
                )
                return
            if path == "/api/overview":
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                slug, eng = self.server.get_store_for_project(req_proj)
                payload = _overview_payload(
                    eng,
                    namespace=ns,
                    viewer_agent_id=self.server._ui_viewer,
                    projects=self.server._allowed_projects_catalog(),
                    active_project=slug,
                    mcp_active_project=self.server._current_mcp_active_project(),
                    home=self.server._ui_home,
                )
                self._send_json(HTTPStatus.OK, payload, head_only=head_only)
                return
            if path == "/api/search":
                q = _qp("q")
                if not q:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "missing_query", "detail": "q is required"}, head_only=head_only)
                    return
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                slug, eng = self.server.get_store_for_project(req_proj)
                c3_mode = _qp("c3_mode", "prune_and_hydrate")
                doc_type = _qp("doc_type") or None
                mem_kind = _qp("memory_kind") or None
                tag = _qp("tag") or None
                try:
                    limit = max(1, min(32, int(_qp("limit", "12"))))
                    expand_hops = max(0, min(2, int(_qp("expand_hops", "1"))))
                except ValueError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_int"}, head_only=head_only)
                    return
                if doc_type and doc_type not in ALLOWED_DOC_TYPES:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_doc_type"}, head_only=head_only)
                    return
                if mem_kind and mem_kind not in ALLOWED_MEMORY_KINDS:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_memory_kind"}, head_only=head_only)
                    return
                res = eng.recall(
                    q,
                    limit=limit,
                    namespace=ns,
                    memory_kind=mem_kind,
                    viewer_agent_id=self.server._ui_viewer,
                    c3_mode=c3_mode,
                    expand_hops=expand_hops,
                    tag=tag,
                    doc_type=doc_type,
                )
                res["graph"] = _build_search_graph(
                    eng,
                    items=res.get("items") or (),
                    related_items=res.get("related_items") or (),
                    namespace=ns,
                    viewer_agent_id=self.server._ui_viewer,
                )
                res["active_project"] = slug
                self._send_json(HTTPStatus.OK, res, head_only=head_only)
                return
            if path == "/api/audit":
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                slug, eng = self.server.get_store_for_project(req_proj)
                rep = audit_store_conflicts(eng, namespace=ns, viewer_agent_id=self.server._ui_viewer, auto_link_contradicts=False)
                all_c = list(rep.get("conflicts") or [])
                if len(all_c) > MAX_AUDIT_RESPONSE_CONFLICTS:
                    rep["conflicts"] = all_c[:MAX_AUDIT_RESPONSE_CONFLICTS]
                    rep["conflicts_truncated"] = True
                rep["active_project"] = slug
                self._send_json(HTTPStatus.OK, rep, head_only=head_only)
                return
            if path.startswith("/api/item/"):
                item_id = _validate_item_id_param(urllib.parse.unquote(path[len("/api/item/") :]))
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                _, eng = self.server.get_store_for_project(req_proj)
                det = _item_detail_with_links(eng, item_id, namespace=ns, viewer_agent_id=self.server._ui_viewer)
                status = HTTPStatus.OK if det.get("ok") else HTTPStatus.NOT_FOUND
                self._send_json(status, det, head_only=head_only)
                return
            if path == "/api/source":
                sf = _qp("file")
                if not sf:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "missing_file", "detail": "file is required"}, head_only=head_only)
                    return
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                slug, eng = self.server.get_store_for_project(req_proj)
                sdoc = get_source_document_chunks(eng, sf, namespace=ns, viewer_agent_id=self.server._ui_viewer)
                sdoc["active_project"] = slug
                status = HTTPStatus.OK if sdoc.get("ok") else HTTPStatus.NOT_FOUND
                self._send_json(status, sdoc, head_only=head_only)
                return
            if path.startswith("/item/"):
                item_id = _validate_item_id_param(urllib.parse.unquote(path[len("/item/") :]))
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                lg = _qp("lang", "en")
                th = _qp("theme", "dark")
                slug, eng = self.server.get_store_for_project(req_proj)
                det = _item_detail_with_links(eng, item_id, namespace=ns, viewer_agent_id=self.server._ui_viewer)
                if not det.get("ok"):
                    body = _render_not_found_html(
                        "Record Not Found",
                        f"Item not found or not visible: {item_id}",
                        project=slug,
                        namespace=ns,
                        lang=lg,
                        theme=th,
                    ).encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.NOT_FOUND,
                        "text/html; charset=utf-8",
                        body,
                        head_only=head_only,
                        csp_header=_STATIC_VIEW_CSP_HEADER,
                    )
                    return
                page_html = render_item_html(det, project=slug, namespace=ns, dashboard_base="", lang=lg, theme=th)
                self._send_bytes(
                    HTTPStatus.OK,
                    "text/html; charset=utf-8",
                    page_html.encode("utf-8"),
                    head_only=head_only,
                    csp_header=_STATIC_VIEW_CSP_HEADER,
                )
                return
            if path == "/source":
                sf = _qp("file")
                lg = _qp("lang", "en")
                th = _qp("theme", "dark")
                if not sf:
                    body = _render_not_found_html("Missing Source File", "Query parameter `file` is required.", lang=lg, theme=th).encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.BAD_REQUEST,
                        "text/html; charset=utf-8",
                        body,
                        head_only=head_only,
                        csp_header=_STATIC_VIEW_CSP_HEADER,
                    )
                    return
                req_proj = _qp("project") or None
                ns = _qp("namespace", "default")
                hl = _qp("highlight")
                slug, eng = self.server.get_store_for_project(req_proj)
                sdoc = get_source_document_chunks(eng, sf, namespace=ns, viewer_agent_id=self.server._ui_viewer)
                if not sdoc.get("ok"):
                    body = _render_not_found_html(
                        "Source Document Not Found",
                        f"No stored chunks found in DB for source_file: {sf}",
                        project=slug,
                        namespace=ns,
                        lang=lg,
                        theme=th,
                    ).encode("utf-8")
                    self._send_bytes(
                        HTTPStatus.NOT_FOUND,
                        "text/html; charset=utf-8",
                        body,
                        head_only=head_only,
                        csp_header=_STATIC_VIEW_CSP_HEADER,
                    )
                    return
                page_html = render_source_html(
                    sdoc,
                    project=slug,
                    namespace=ns,
                    highlight_id=hl,
                    dashboard_base="",
                    lang=lg,
                    theme=th,
                )
                self._send_bytes(
                    HTTPStatus.OK,
                    "text/html; charset=utf-8",
                    page_html.encode("utf-8"),
                    head_only=head_only,
                    csp_header=_STATIC_VIEW_CSP_HEADER,
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not_found"}, head_only=head_only)
        except (PersonalLiteValidationError, ValueError) as exc:
            if path.startswith("/item/") or path == "/source":
                err_body = _render_not_found_html("Invalid Request", str(exc)).encode("utf-8")
                self._send_bytes(
                    HTTPStatus.BAD_REQUEST,
                    "text/html; charset=utf-8",
                    err_body,
                    head_only=head_only,
                    csp_header=_STATIC_VIEW_CSP_HEADER,
                )
                return
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "validation_error", "detail": str(exc)}, head_only=head_only)
        except Exception as exc:
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": type(exc).__name__, "detail": "internal_error"},
                head_only=head_only,
            )


def create_ui_server(
    *,
    host: str = "127.0.0.1",
    port: int = 18480,
    home: Optional[Path] = None,
    project: Optional[str] = None,
    db_path: Optional[Path] = None,
    viewer_agent_id: Optional[str] = None,
    allow_plaintext_ui: bool = False,
    active_project_getter: Optional[Callable[[], Optional[str]]] = None,
    server_token: Optional[str] = None,
    idle_timeout_seconds: float = 0.0,
) -> MoriesLiteUIServer:
    """Create a loopback-only read-only Mories Lite local dashboard HTTP server."""
    h = str(host or "127.0.0.1").strip().lower()
    if h not in ALLOWED_UI_HOSTS:
        raise PersonalLiteValidationError(
            f"Refusing non-loopback UI bind host {host!r}; allowed hosts: {sorted(ALLOWED_UI_HOSTS)}"
        )
    if isinstance(port, bool) or not isinstance(port, int) or port < 0 or port > 65535:
        raise PersonalLiteValidationError("port must be an integer in [0, 65535]")

    # Validate --db-path WITHOUT pre-resolving symlinks so symlink/ancestor guards stay intact
    pinned = _validate_db_path(db_path) if db_path is not None else None
    eff_project = project
    if pinned is None and not eff_project:
        # Honor bindings.json / MORIES_LITE_PROJECT / MORIES_LITE_DB_PATH when --project is omitted
        resolved_path, resolved_slug, _ = resolve_db_path(project=None, home=home)
        if resolved_slug == "custom":
            pinned = _validate_db_path(resolved_path)
            eff_project = "custom"
        else:
            eff_project = resolved_slug

    server_cls = _MoriesLiteUIServerIPv6 if ":" in h else MoriesLiteUIServer
    srv = server_cls(
        (h, int(port)),
        _MoriesLiteUIHandler,
        home=home,
        default_project=eff_project,
        pinned_db_path=pinned,
        viewer_agent_id=viewer_agent_id,
        allow_plaintext_ui=allow_plaintext_ui,
        active_project_getter=active_project_getter,
        server_token=server_token,
        idle_timeout_seconds=idle_timeout_seconds,
    )
    # Fail closed immediately on startup if the requested default DB is missing or encrypted without opt-in
    try:
        srv.get_store_for_project(eff_project)
    except Exception:
        srv.server_close()
        raise
    return srv


__all__ = [
    "ALLOWED_UI_HOSTS",
    "MoriesLiteUIServer",
    "create_ui_server",
    "get_source_document_chunks",
    "render_item_html",
    "render_source_html",
]
